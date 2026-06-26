#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
统一数据库管理模块
本模块提供集中的数据库操作管理：
- 数据库连接管理（单例模式）
- 统一的表创建和迁移接口
- 数据清理和归档功能
- 数据库统计和监控
"""

import os
import sqlite3
import threading
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from contextlib import contextmanager

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class DatabaseManager:
    """
    数据库管理器 - 单例模式
    提供线程安全的数据库访问和统一的管理接口。
    """
    
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        self._local = threading.local()
        self._ensure_database()
    
    def _get_connection(self) -> sqlite3.Connection:
        """获取当前线程的数据库连接"""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn
    
    def _ensure_database(self):
        """确保数据库和表存"""
        if not os.path.exists(DB_PATH):
            from init_database import init_db
            init_db()
        else:
            self._create_indexes_if_missing()
    
    def _create_indexes_if_missing(self):
        """检查并创建缺失的索"""
        conn = self._get_connection()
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
            ('idx_users_username', 'users(username)'),
            ('idx_users_is_active', 'users(is_active)'),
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
    
    @contextmanager
    def get_cursor(self):
        """获取数据库游标的上下文管理器"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            yield cursor
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    
    def execute(self, query: str, params: tuple = ()) -> sqlite3.Cursor:
        """
        执行SQL语句        
        参数:
            query: SQL语句
            params: 参数元组
            
        返回:
            sqlite3.Cursor: 游标对象
        """
        with self.get_cursor() as cursor:
            cursor.execute(query, params)
            return cursor
    
    def fetchone(self, query: str, params: tuple = ()) -> Optional[sqlite3.Row]:
        """执行查询并返回一"""
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute(query, params)
        return cursor.fetchone()
    
    def fetchall(self, query: str, params: tuple = ()) -> List[sqlite3.Row]:
        """执行查询并返回所有行"""
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute(query, params)
        return cursor.fetchall()
    
    def insert_detection_record(self, url: str, result: str, risk_level: str,
                                  duration: float, offline_score: float,
                                  online_score: float, ai_score: float,
                                  final_score: float, detail: str) -> int:
        """
        插入检测记录        
        返回:
            int: 新记录的ID
        """
        with self.get_cursor() as cursor:
            cursor.execute('''
                INSERT INTO detection_history 
                (url, result, risk_level, duration, offline_score, online_score, 
                 ai_score, final_score, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (url, result, risk_level, duration, offline_score, online_score,
                  ai_score, final_score, detail))
            return cursor.lastrowid
    
    def get_detection_history(self, limit: int = 100, offset: int = 0,
                               risk_level: str = None, result: str = None) -> List[Dict[str, Any]]:
        """
        获取检测历史记录        
        参数:
            limit: 返回记录数限            offset: 偏移            risk_level: 风险等级过滤
            result: 检测结果过            
        返回:
            List[Dict]: 检测历史记录列"        """
        query = 'SELECT * FROM detection_history WHERE 1=1'
        params = []
        
        if risk_level:
            query += ' AND risk_level = ?'
            params.append(risk_level)
        
        if result:
            query += ' AND result = ?'
            params.append(result)
        
        query += ' ORDER BY detection_time DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        rows = self.fetchall(query, tuple(params))
        return [dict(row) for row in rows]
    
    def cleanup_old_data(self, days_to_keep: int = 90, keep_favorites: bool = True, username: str = None) -> int:
        """
        清理过期的历史数据        
        参数:
            days_to_keep: 保留最近多少天的数            keep_favorites: 是否保留收藏的记            username: 如果指定，只清理该用户的数据；如果为None，清理所有用户的数据
            
        返回:
            int: 删除的记录数
        """
        with self.get_cursor() as cursor:
            if username:
                if keep_favorites:
                    cursor.execute(f'''
                        DELETE FROM detection_history 
                        WHERE detection_time < datetime('now', '-{days_to_keep} days')
                        AND is_favorite = 0
                        AND username = ?
                    ''', (username,))
                else:
                    cursor.execute(f'''
                        DELETE FROM detection_history 
                        WHERE detection_time < datetime('now', '-{days_to_keep} days')
                        AND username = ?
                    ''', (username,))
            else:
                if keep_favorites:
                    cursor.execute(f'''
                        DELETE FROM detection_history 
                        WHERE detection_time < datetime('now', '-{days_to_keep} days')
                        AND is_favorite = 0
                    ''')
                else:
                    cursor.execute(f'''
                        DELETE FROM detection_history 
                        WHERE detection_time < datetime('now', '-{days_to_keep} days')
                    ''')
            
            deleted = cursor.rowcount
            
            cursor.execute('VACUUM')
            
            return deleted
    
    def get_stats(self) -> Dict[str, Any]:
        """获取数据库统计信"""
        stats = {}
        
        row = self.fetchone('SELECT COUNT(*) as count FROM detection_history')
        stats['total_detections'] = row['count'] if row else 0
        
        row = self.fetchone('SELECT COUNT(*) as count FROM detection_history WHERE is_favorite = 1')
        stats['favorites'] = row['count'] if row else 0
        
        row = self.fetchone("SELECT COUNT(*) as count FROM detection_history WHERE detection_time > datetime('now', '-7 days')")
        stats['recent_7days'] = row['count'] if row else 0
        
        row = self.fetchone("SELECT COUNT(*) as count FROM detection_history WHERE result = '钓鱼'")
        stats['phishing_count'] = row['count'] if row else 0
        
        row = self.fetchone("SELECT COUNT(*) as count FROM detection_history WHERE result = '正常'")
        stats['normal_count'] = row['count'] if row else 0
        
        row = self.fetchone('SELECT COUNT(*) as count FROM feature_library')
        stats['feature_count'] = row['count'] if row else 0
        
        row = self.fetchone('SELECT COUNT(*) as count FROM users WHERE is_active = 1')
        stats['user_count'] = row['count'] if row else 0
        
        if os.path.exists(DB_PATH):
            stats['db_size_mb'] = round(os.path.getsize(DB_PATH) / (1024 * 1024), 2)
        else:
            stats['db_size_mb'] = 0
        
        return stats
    
    def optimize_database(self):
        """优化数据库（执行VACUUM和ANALYZE"""
        conn = self._get_connection()
        cursor = conn.cursor()
        cursor.execute('VACUUM')
        cursor.execute('ANALYZE')
        conn.commit()
    
    def close(self):
        """关闭数据库连"""
        if hasattr(self._local, 'conn') and self._local.conn:
            self._local.conn.close()
            self._local.conn = None


_db_manager = None


def get_db_manager() -> DatabaseManager:
    """获取数据库管理器单例"""
    global _db_manager
    if _db_manager is None:
        _db_manager = DatabaseManager()
    return _db_manager


if __name__ == '__main__':
    print("=" * 50)
    print("数据库管理模块测")
    print("=" * 50)
    
    db = get_db_manager()
    
    stats = db.get_stats()
    print(f"\n数据库统")
    print(f"  总检测记 {stats['total_detections']}")
    print(f"  收藏记录: {stats['favorites']}")
    print(f"  天检 {stats['recent_7days']}")
    print(f"  钓鱼网站: {stats['phishing_count']}")
    print(f"  正常网站: {stats['normal_count']}")
    print(f"  特征 {stats['feature_count']}")
    print(f"  活跃用户: {stats['user_count']}")
    print(f"  数据库大 {stats['db_size_mb']} MB")
    
    print("\n数据库管理模块工作正常")
