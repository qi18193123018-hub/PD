#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全工具模块。

本模块提供密码哈希、验证和敏感数据加密功能：
- 使用bcrypt进行密码哈希（带盐值）
- 使用Fernet对称加密存储敏感配置
- 提供安全的密钥管理功能
"""

import os
import base64
import json
import secrets
from typing import Optional, Tuple

try:
    import bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False
    import hashlib

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

SECURITY_DIR = os.path.dirname(__file__)
SECRET_KEY_FILE = os.path.join(SECURITY_DIR, 'config', '.secret')
ENCRYPTED_CONFIG_FILE = os.path.join(SECURITY_DIR, 'config', '.encrypted_config')


class PasswordManager:
    """
    密码管理器 - 使用bcrypt进行安全的密码哈希和验证。
    
    如果bcrypt不可用，降级使用SHA256+盐值（安全性较低）。
    """
    
    @staticmethod
    def hash_password(password: str) -> str:
        """
        对密码进行哈希处理。
        
        参数:
            password: 明文密码
            
        返回:
            str: 哈希后的密码字符串
        """
        if HAS_BCRYPT:
            salt = bcrypt.gensalt(rounds=12)
            hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
            return hashed.decode('utf-8')
        else:
            salt = secrets.token_hex(16)
            hashed = hashlib.sha256((salt + password).encode('utf-8')).hexdigest()
            return f"sha256${salt}${hashed}"
    
    @staticmethod
    def verify_password(password: str, hashed: str) -> bool:
        """
        验证密码是否正确。
        
        参数:
            password: 明文密码
            hashed: 存储的哈希密码
            
        返回:
            bool: 密码是否匹配
        """
        if not hashed:
            return False
            
        if HAS_BCRYPT and hashed.startswith('$2b$'):
            try:
                return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
            except (ValueError, TypeError):
                return False
        elif hashed.startswith('sha256$'):
            parts = hashed.split('$')
            if len(parts) != 3:
                return False
            _, salt, stored_hash = parts
            computed = hashlib.sha256((salt + password).encode('utf-8')).hexdigest()
            return secrets.compare_digest(computed, stored_hash)
        else:
            computed = hashlib.sha256(password.encode('utf-8')).hexdigest()
            return secrets.compare_digest(computed, hashed)
    
    @staticmethod
    def needs_rehash(hashed: str) -> bool:
        """
        检查密码哈希是否需要更新。
        
        参数:
            hashed: 存储的哈希密码
            
        返回:
            bool: 是否需要重新哈希
        """
        if HAS_BCRYPT:
            if not hashed.startswith('$2b$'):
                return True
            try:
                return bcrypt.check_needs_rehash(hashed.encode('utf-8'))
            except (ValueError, TypeError):
                return True
        return not hashed.startswith('sha256$')


import secrets


class SecureConfigManager:
    """
    安全配置管理器 - 使用Fernet加密存储敏感配置。
    
    用于安全存储"记住密码"功能中的密码、API密钥等敏感数据。
    """
    
    def __init__(self):
        self._cipher = None
        self._init_cipher()
    
    def _init_cipher(self):
        """初始化加密器"""
        if not HAS_CRYPTOGRAPHY:
            return
            
        key = self._load_or_create_key()
        if key:
            self._cipher = Fernet(key)
    
    def _load_or_create_key(self) -> Optional[bytes]:
        """加载或创建加密密钥"""
        os.makedirs(os.path.dirname(SECRET_KEY_FILE), exist_ok=True)
        
        if os.path.exists(SECRET_KEY_FILE):
            try:
                with open(SECRET_KEY_FILE, 'rb') as f:
                    return f.read()
            except (OSError, IOError):
                pass
        
        key = Fernet.generate_key()
        try:
            with open(SECRET_KEY_FILE, 'wb') as f:
                f.write(key)
            os.chmod(SECRET_KEY_FILE, 0o600)
            return key
        except (OSError, IOError):
            return None
    
    def encrypt(self, plaintext: str) -> Optional[str]:
        """
        加密字符串。
        
        参数:
            plaintext: 明文字符串
            
        返回:
            Optional[str]: 加密后的字符串，加密失败返回None
        """
        if not self._cipher or not plaintext:
            return None
        try:
            return self._cipher.encrypt(plaintext.encode('utf-8')).decode('utf-8')
        except (ValueError, TypeError):
            return None
    
    def decrypt(self, ciphertext: str) -> Optional[str]:
        """
        解密字符串。
        
        参数:
            ciphertext: 加密后的字符串
            
        返回:
            Optional[str]: 解密后的明文，解密失败返回None
        """
        if not self._cipher or not ciphertext:
            return None
        try:
            return self._cipher.decrypt(ciphertext.encode('utf-8')).decode('utf-8')
        except (ValueError, TypeError, Exception):
            return None
    
    def save_encrypted_config(self, key: str, value: str) -> bool:
        """
        保存加密的配置项。
        
        参数:
            key: 配置键名
            value: 配置值（明文）
            
        返回:
            bool: 是否保存成功
        """
        encrypted = self.encrypt(value)
        if encrypted is None:
            return False
            
        config = {}
        if os.path.exists(ENCRYPTED_CONFIG_FILE):
            try:
                with open(ENCRYPTED_CONFIG_FILE, 'r', encoding='utf-8') as f:
                    config = json.load(f)
            except (json.JSONDecodeError, OSError):
                config = {}
        
        config[key] = encrypted
        
        try:
            with open(ENCRYPTED_CONFIG_FILE, 'w', encoding='utf-8') as f:
                json.dump(config, f, indent=2)
            os.chmod(ENCRYPTED_CONFIG_FILE, 0o600)
            return True
        except (OSError, IOError):
            return False
    
    def load_encrypted_config(self, key: str) -> Optional[str]:
        """
        加载并解密配置项。
        
        参数:
            key: 配置键名
            
        返回:
            Optional[str]: 解密后的配置值，失败返回None
        """
        if not os.path.exists(ENCRYPTED_CONFIG_FILE):
            return None
            
        try:
            with open(ENCRYPTED_CONFIG_FILE, 'r', encoding='utf-8') as f:
                config = json.load(f)
        except (json.JSONDecodeError, OSError):
            return None
        
        encrypted = config.get(key)
        if encrypted:
            return self.decrypt(encrypted)
        return None


_secure_config_manager = None


def get_secure_config_manager() -> SecureConfigManager:
    """获取安全配置管理器单例"""
    global _secure_config_manager
    if _secure_config_manager is None:
        _secure_config_manager = SecureConfigManager()
    return _secure_config_manager


def hash_password(password: str) -> str:
    """便捷函数：哈希密码"""
    return PasswordManager.hash_password(password)


def verify_password(password: str, hashed: str) -> bool:
    """便捷函数：验证密码"""
    return PasswordManager.verify_password(password, hashed)


def encrypt_value(value: str) -> Optional[str]:
    """便捷函数：加密值"""
    return get_secure_config_manager().encrypt(value)


def decrypt_value(value: str) -> Optional[str]:
    """便捷函数：解密值"""
    return get_secure_config_manager().decrypt(value)


def save_secure_config(key: str, value: str) -> bool:
    """便捷函数：保存加密配置"""
    return get_secure_config_manager().save_encrypted_config(key, value)


def load_secure_config(key: str) -> Optional[str]:
    """便捷函数：加载解密配置"""
    return get_secure_config_manager().load_encrypted_config(key)


if __name__ == '__main__':
    print("=" * 50)
    print("安全工具模块测试")
    print("=" * 50)
    
    test_password = "test123456"
    print(f"\n测试密码: {test_password}")
    
    hashed = hash_password(test_password)
    print(f"哈希结果: {hashed[:50]}...")
    
    verified = verify_password(test_password, hashed)
    print(f"验证结果: {verified}")
    
    wrong_verified = verify_password("wrong_password", hashed)
    print(f"错误密码验证: {wrong_verified}")
    
    print("\n加密配置测试:")
    save_secure_config('test_key', 'sensitive_value')
    loaded = load_secure_config('test_key')
    print(f"保存并加载: {loaded}")
    
    print("\n✅ 安全工具模块工作正常")
