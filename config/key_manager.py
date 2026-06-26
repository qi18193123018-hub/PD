#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
API密钥管理模块 - 毕业设计专用（修复版）
功能：使用Fernet对称加密对VirusTotal API密钥进行加密存储
      密钥文件保存在 config/secret.key，密钥配置文件保存为 config/api_keys.json（加密后）
"""

import os
import json
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # ✅ 正确的导入路径
from cryptography.hazmat.primitives import hashes
import base64

# 配置文件路径
CONFIG_DIR = os.path.dirname(__file__)
KEY_FILE = os.path.join(CONFIG_DIR, 'secret.key')
API_KEY_FILE = os.path.join(CONFIG_DIR, 'api_keys.json')


class KeyManager:
    def __init__(self):
        self.cipher = None
        self._load_or_create_key()

    def _load_or_create_key(self):
        """加载或生成加密密钥"""
        if os.path.exists(KEY_FILE):
            with open(KEY_FILE, 'rb') as f:
                key = f.read()
        else:
            # 生成随机密钥并保存
            key = Fernet.generate_key()
            with open(KEY_FILE, 'wb') as f:
                f.write(key)
        self.cipher = Fernet(key)

    def encrypt(self, plain_text):
        """加密字符串"""
        return self.cipher.encrypt(plain_text.encode()).decode()

    def decrypt(self, encrypted_text):
        """解密字符串"""
        return self.cipher.decrypt(encrypted_text.encode()).decode()

    def save_api_key(self, platform, api_key):
        """保存加密后的API密钥到JSON文件"""
        encrypted = self.encrypt(api_key)
        data = {}
        if os.path.exists(API_KEY_FILE):
            with open(API_KEY_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
        data[platform] = {
            'key': encrypted,
            'added': str(__import__('datetime').datetime.now())
        }
        with open(API_KEY_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        print(f"✅ {platform} API密钥已加密保存。")

    def load_api_key(self, platform):
        """从JSON文件加载并解密API密钥"""
        if not os.path.exists(API_KEY_FILE):
            return None
        with open(API_KEY_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if platform in data:
            encrypted = data[platform]['key']
            return self.decrypt(encrypted)
        return None


# 单例实例
_manager = None


def get_key_manager():
    global _manager
    if _manager is None:
        _manager = KeyManager()
    return _manager


if __name__ == "__main__":
    print("\n" + "=" * 50)
    print("🔐 毕业设计 · API密钥管理工具")
    print("=" * 50)
    print("\n1. 设置 VirusTotal API 密钥")
    print("2. 查看已保存的密钥")
    print("3. 跳过（不使用付费API）")

    choice = input("\n请选择 (1/2/3): ").strip()

    if choice == '1':
        key = input("请输入你的 VirusTotal API 密钥: ").strip()
        if key:
            km = get_key_manager()
            km.save_api_key('virustotal', key)
            print("\n✅ 密钥已加密保存至 config/api_keys.json")
    elif choice == '2':
        km = get_key_manager()
        key = km.load_api_key('virustotal')
        if key:
            print(f"\n✅ VirusTotal 密钥: {key[:4]}******{key[-4:]}")
        else:
            print("\n❌ 未找到 VirusTotal 密钥")
    else:
        print("\n⏭️ 已跳过密钥配置，将仅使用免费API进行检测。")

    input("\n按回车键退出...")