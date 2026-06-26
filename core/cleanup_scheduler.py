#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据清理调度模块。

本模块提供自动清理过期数据的功能：
- 根据用户配置的清理周期自动执行清理
- 支持每日、每周、每半月、每月清理
- 记录上次清理时间，避免重复清理
"""

import os
import configparser
from datetime import datetime, timedelta
from typing import Optional

CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'config.ini')
LAST_CLEANUP_FILE = os.path.join(os.path.dirname(__file__), 'config', '.last_cleanup')


def get_cleanup_config() -> dict:
    """
    从配置文件读取清理设置。
    
    返回:
        dict: 包含清理设置的字典
    """
    config = configparser.ConfigParser()
    if os.path.exists(CONFIG_FILE):
        try:
            config.read(CONFIG_FILE, encoding='utf-8')
        except UnicodeDecodeError:
            config.read(CONFIG_FILE, encoding='gbk')
    
    return {
        'auto_cleanup': config.getboolean('Cleanup', 'auto_cleanup', fallback=False),
        'interval': config.get('Cleanup', 'interval', fallback='never'),
        'days_to_keep': config.getint('Cleanup', 'days_to_keep', fallback=90),
        'keep_favorites': config.getboolean('Cleanup', 'keep_favorites', fallback=True),
    }


def get_last_cleanup_time() -> Optional[datetime]:
    """
    获取上次清理时间。
    
    返回:
        datetime: 上次清理时间，如果从未清理则返回None
    """
    if not os.path.exists(LAST_CLEANUP_FILE):
        return None
    
    try:
        with open(LAST_CLEANUP_FILE, 'r', encoding='utf-8') as f:
            time_str = f.read().strip()
            return datetime.fromisoformat(time_str)
    except (OSError, ValueError):
        return None


def save_last_cleanup_time(cleanup_time: datetime):
    """
    保存上次清理时间。
    
    参数:
        cleanup_time: 清理时间
    """
    config_dir = os.path.dirname(LAST_CLEANUP_FILE)
    if not os.path.exists(config_dir):
        os.makedirs(config_dir, exist_ok=True)
    
    try:
        with open(LAST_CLEANUP_FILE, 'w', encoding='utf-8') as f:
            f.write(cleanup_time.isoformat())
    except OSError:
        pass


def should_cleanup() -> bool:
    """
    判断是否应该执行清理。
    
    返回:
        bool: 是否应该执行清理
    """
    config = get_cleanup_config()
    
    if not config['auto_cleanup']:
        return False
    
    interval = config['interval']
    if interval == 'never':
        return False
    
    last_cleanup = get_last_cleanup_time()
    now = datetime.now()
    
    if last_cleanup is None:
        return True
    
    interval_days = {
        'daily': 1,
        'weekly': 7,
        'biweekly': 14,
        'monthly': 30,
    }
    
    days = interval_days.get(interval, 999)
    return (now - last_cleanup) >= timedelta(days=days)


def run_scheduled_cleanup(days_to_keep: int = None, keep_favorites: bool = None, username: str = None) -> int:
    """
    执行计划清理。
    
    参数:
        days_to_keep: 保留天数（可选，如果为None则从配置读取）
        keep_favorites: 是否保留收藏（可选，如果为None则从配置读取）
        username: 用户名（可选，如果指定则只清理该用户的数据）
    
    返回:
        int: 删除的记录数，-1表示未执行
    """
    if not should_cleanup() and username is None:
        return -1
    
    config = get_cleanup_config()
    
    if days_to_keep is None:
        days_to_keep = config['days_to_keep']
    if keep_favorites is None:
        keep_favorites = config['keep_favorites']
    
    try:
        from db_manager import get_db_manager
        db = get_db_manager()
        deleted = db.cleanup_old_data(
            days_to_keep=days_to_keep,
            keep_favorites=keep_favorites,
            username=username
        )
        if username is None:
            save_last_cleanup_time(datetime.now())
        return deleted
    except Exception as e:
        print(f"[ERROR] 自动清理失败: {e}")
        return -1


def get_next_cleanup_time() -> Optional[datetime]:
    """
    获取下次清理时间。
    
    返回:
        datetime: 下次清理时间，如果未启用则返回None
    """
    config = get_cleanup_config()
    
    if not config['auto_cleanup'] or config['interval'] == 'never':
        return None
    
    last_cleanup = get_last_cleanup_time()
    now = datetime.now()
    
    interval_days = {
        'daily': 1,
        'weekly': 7,
        'biweekly': 14,
        'monthly': 30,
    }
    
    days = interval_days.get(config['interval'], 999)
    
    if last_cleanup is None:
        return now
    
    return last_cleanup + timedelta(days=days)


def get_cleanup_status_text() -> str:
    """
    获取清理状态的文本描述。
    
    返回:
        str: 清理状态描述
    """
    config = get_cleanup_config()
    
    if not config['auto_cleanup']:
        return "自动清理已关闭"
    
    interval_names = {
        'daily': '每日',
        'weekly': '每周',
        'biweekly': '每半月',
        'monthly': '每月',
        'never': '不清理',
    }
    
    interval_text = interval_names.get(config['interval'], '未知')
    
    last_cleanup = get_last_cleanup_time()
    if last_cleanup:
        last_text = last_cleanup.strftime('%Y-%m-%d %H:%M')
    else:
        last_text = "从未执行"
    
    next_cleanup = get_next_cleanup_time()
    if next_cleanup:
        next_text = next_cleanup.strftime('%Y-%m-%d %H:%M')
    else:
        next_text = "未计划"
    
    return f"清理周期: {interval_text}\n上次清理: {last_text}\n下次清理: {next_text}"


if __name__ == '__main__':
    print("=" * 50)
    print("数据清理调度模块测试")
    print("=" * 50)
    
    print(f"\n配置信息:")
    config = get_cleanup_config()
    print(f"  自动清理: {config['auto_cleanup']}")
    print(f"  清理周期: {config['interval']}")
    print(f"  保留天数: {config['days_to_keep']}")
    print(f"  保留收藏: {config['keep_favorites']}")
    
    print(f"\n状态信息:")
    print(get_cleanup_status_text())
    
    print(f"\n是否应该清理: {should_cleanup()}")
    
    print("\n✅ 数据清理调度模块工作正常")
