#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
日志配置模块。

本模块提供统一的日志配置和管理功能：
- 配置日志格式和输出目标
- 支持控制台和文件输出
- 提供日志级别管理
- 自动创建日志目录

使用方法:
    from log_config import get_logger
    logger = get_logger(__name__)
    logger.info("这是一条信息日志")
    logger.warning("这是一条警告日志")
    logger.error("这是一条错误日志")
"""

import os
import sys
import logging
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Optional

LOG_DIR = os.path.join(os.path.dirname(__file__), 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'phishing_detector.log')
LOG_MAX_SIZE = 10 * 1024 * 1024
LOG_BACKUP_COUNT = 5

LOG_FORMAT = '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
DATE_FORMAT = '%Y-%m-%d %H:%M:%S'

_initialized = False
_log_level = logging.INFO


def ensure_log_dir():
    """确保日志目录存在"""
    if not os.path.exists(LOG_DIR):
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
        except OSError:
            pass


def setup_logging(level: int = None, log_to_file: bool = True, log_to_console: bool = True) -> logging.Logger:
    """
    配置全局日志设置。
    
    参数:
        level: 日志级别（logging.DEBUG/INFO/WARNING/ERROR/CRITICAL）
        log_to_file: 是否输出到文件
        log_to_console: 是否输出到控制台
        
    返回:
        logging.Logger: 根日志器
    """
    global _initialized, _log_level
    
    if _initialized:
        return logging.getLogger()
    
    _log_level = level if level is not None else logging.INFO
    
    root_logger = logging.getLogger()
    root_logger.setLevel(_log_level)
    
    formatter = logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT)
    
    if log_to_console:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(_log_level)
        console_handler.setFormatter(formatter)
        root_logger.addHandler(console_handler)
    
    if log_to_file:
        ensure_log_dir()
        try:
            file_handler = RotatingFileHandler(
                LOG_FILE,
                maxBytes=LOG_MAX_SIZE,
                backupCount=LOG_BACKUP_COUNT,
                encoding='utf-8'
            )
            file_handler.setLevel(_log_level)
            file_handler.setFormatter(formatter)
            root_logger.addHandler(file_handler)
        except OSError:
            pass
    
    _initialized = True
    return root_logger


def get_logger(name: str = None, level: int = None) -> logging.Logger:
    """
    获取日志器实例。
    
    参数:
        name: 日志器名称（通常使用__name__）
        level: 日志级别（可选，默认使用全局级别）
        
    返回:
        logging.Logger: 日志器实例
    """
    if not _initialized:
        setup_logging()
    
    logger = logging.getLogger(name)
    if level is not None:
        logger.setLevel(level)
    
    return logger


def set_log_level(level: int):
    """
    设置全局日志级别。
    
    参数:
        level: 日志级别（logging.DEBUG/INFO/WARNING/ERROR/CRITICAL）
    """
    global _log_level
    _log_level = level
    logging.getLogger().setLevel(level)
    for handler in logging.getLogger().handlers:
        handler.setLevel(level)


def get_log_level_name() -> str:
    """获取当前日志级别名称"""
    return logging.getLevelName(_log_level)


def log_exception(logger: logging.Logger, message: str, exc: Exception = None):
    """
    记录异常信息。
    
    参数:
        logger: 日志器实例
        message: 错误消息
        exc: 异常对象（可选）
    """
    if exc:
        logger.error(f"{message}: {exc}", exc_info=True)
    else:
        logger.error(message, exc_info=True)


class LogLevel:
    """日志级别常量"""
    DEBUG = logging.DEBUG
    INFO = logging.INFO
    WARNING = logging.WARNING
    ERROR = logging.ERROR
    CRITICAL = logging.CRITICAL


if __name__ == '__main__':
    print("=" * 50)
    print("日志配置模块测试")
    print("=" * 50)
    
    setup_logging(level=logging.DEBUG)
    logger = get_logger(__name__)
    
    logger.debug("这是一条调试日志")
    logger.info("这是一条信息日志")
    logger.warning("这是一条警告日志")
    logger.error("这是一条错误日志")
    logger.critical("这是一条严重错误日志")
    
    print(f"\n日志文件位置: {LOG_FILE}")
    print(f"当前日志级别: {get_log_level_name()}")
    
    print("\n✅ 日志配置模块工作正常")
