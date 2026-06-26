"""
云端同步模块
基于 Firebase 实现多设备数据同步功能"支持检测历史、配置、白名单等数据的云端备份与恢复"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

try:
    import firebase_admin
    from firebase_admin import auth, credentials, db, firestore
    FIREBASE_AVAILABLE = True
except ImportError:
    FIREBASE_AVAILABLE = False

CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'config.ini')
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
FIREBASE_CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'firebase_config.json')


class CloudSyncManager:
    """云端同步管理器"""
    
    _instance = None
    _initialized = False
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if CloudSyncManager._initialized:
            return
        CloudSyncManager._initialized = True
        
        self.app = None
        self.db = None
        self.current_user = None
        self.current_user_id = None
        self._sync_enabled = False
        self._last_sync_time = None
        self._sync_callbacks: List[Callable] = []
    
    @property
    def is_available(self) -> bool:
        """检查 Firebase 是否可用"""
        return FIREBASE_AVAILABLE
    
    @property
    def is_configured(self) -> bool:
        """检查是否已配置 Firebase"""
        return os.path.exists(FIREBASE_CONFIG_FILE)
    
    @property
    def is_authenticated(self) -> bool:
        """检查是否已认证"""
        return self.current_user is not None
    
    @property
    def sync_enabled(self) -> bool:
        """检查同步是否启用"""
        return self._sync_enabled and self.is_authenticated
    
    def initialize(self, config_path: Optional[str] = None) -> bool:
        """
        初始Firebase        
        Args:
            config_path: Firebase 配置文件路径
            
        Returns:
            是否初始化成"        """
        if not FIREBASE_AVAILABLE:
            return False
        
        if self.app is not None:
            return True
        
        config_file = config_path or FIREBASE_CONFIG_FILE
        if not os.path.exists(config_file):
            return False
        
        try:
            with open(config_file, 'r', encoding='utf-8') as f:
                config = json.load(f)
            
            if 'project_id' not in config:
                return False
            
            cred_dict = {
                'type': config.get('type', 'service_account'),
                'project_id': config.get('project_id'),
                'private_key_id': config.get('private_key_id'),
                'private_key': config.get('private_key', '').replace('\\n', '\n'),
                'client_email': config.get('client_email'),
                'client_id': config.get('client_id'),
                'auth_uri': config.get('auth_uri', 'https://accounts.google.com/o/oauth2/auth'),
                'token_uri': config.get('token_uri', 'https://oauth2.googleapis.com/token'),
                'auth_provider_x509_cert_url': config.get('auth_provider_x509_cert_url', 'https://www.googleapis.com/oauth2/v1/certs'),
                'client_x509_cert_url': config.get('client_x509_cert_url'),
            }
            
            cred = credentials.Certificate(cred_dict)
            self.app = firebase_admin.initialize_app(cred, {
                'databaseURL': config.get('database_url', f"https://{config['project_id']}-default-rtdb.firebaseio.com")
            })
            
            self.db = firestore.client()
            return True
            
        except Exception as e:
            print(f"Firebase 初始化失 {e}")
            return False
    
    def register_user(self, email: str, password: str) -> Dict[str, Any]:
        """
        注册新用户        
        Args:
            email: 用户邮箱
            password: 用户密码
            
        Returns:
            包含成功状态和消息的字"        """
        if not self.is_available:
            return {'success': False, 'message': 'Firebase 未安'}
        
        if self.app is None:
            if not self.initialize():
                return {'success': False, 'message': 'Firebase 未配'}
        
        try:
            user = auth.create_user(
                email=email,
                password=password,
                email_verified=False
            )
            
            self.db.collection('users').document(user.uid).set({
                'email': email,
                'created_at': datetime.now().isoformat(),
                'settings': {},
                'sync_enabled': True
            })
            
            return {
                'success': True,
                'message': '注册成功',
                'user_id': user.uid
            }
            
        except auth.EmailAlreadyExistsError:
            return {'success': False, 'message': '该邮箱已被注'}
        except auth.InvalidEmailError:
            return {'success': False, 'message': '邮箱格式无效'}
        except auth.WeakPasswordError:
            return {'success': False, 'message': '密码强度不足，请使用更复杂的密码'}
        except Exception as e:
            return {'success': False, 'message': f'注册失败: {str(e)}'}
    
    def sign_in(self, email: str, password: str) -> Dict[str, Any]:
        """
        用户登录        
        注意：Firebase Admin SDK 不支持直接登录        此方法验证用户是否存在并返回用户信息        实际登录应在客户端使Firebase Client SDK        
        Args:
            email: 用户邮箱
            password: 用户密码
            
        Returns:
            包含成功状态和消息的字"        """
        if not self.is_available:
            return {'success': False, 'message': 'Firebase 未安'}
        
        if self.app is None:
            if not self.initialize():
                return {'success': False, 'message': 'Firebase 未配'}
        
        try:
            user = auth.get_user_by_email(email)
            
            user_doc = self.db.collection('users').document(user.uid).get()
            if user_doc.exists:
                self.current_user = user
                self.current_user_id = user.uid
                self._sync_enabled = user_doc.to_dict().get('sync_enabled', True)
                
                return {
                    'success': True,
                    'message': '登录成功',
                    'user_id': user.uid,
                    'email': user.email
                }
            else:
                self.db.collection('users').document(user.uid).set({
                    'email': user.email,
                    'created_at': datetime.now().isoformat(),
                    'settings': {},
                    'sync_enabled': True
                })
                
                self.current_user = user
                self.current_user_id = user.uid
                self._sync_enabled = True
                
                return {
                    'success': True,
                    'message': '登录成功',
                    'user_id': user.uid,
                    'email': user.email
                }
                
        except auth.UserNotFoundError:
            return {'success': False, 'message': '用户不存'}
        except Exception as e:
            return {'success': False, 'message': f'登录失败: {str(e)}'}
    
    def sign_in_with_token(self, id_token: str) -> Dict[str, Any]:
        """
        使用 ID Token 登录        
        Args:
            id_token: Firebase ID Token
            
        Returns:
            包含成功状态和消息的字"        """
        if not self.is_available:
            return {'success': False, 'message': 'Firebase 未安'}
        
        if self.app is None:
            if not self.initialize():
                return {'success': False, 'message': 'Firebase 未配'}
        
        try:
            decoded_token = auth.verify_id_token(id_token)
            uid = decoded_token['uid']
            
            user = auth.get_user(uid)
            self.current_user = user
            self.current_user_id = uid
            
            user_doc = self.db.collection('users').document(uid).get()
            if user_doc.exists:
                self._sync_enabled = user_doc.to_dict().get('sync_enabled', True)
            
            return {
                'success': True,
                'message': '登录成功',
                'user_id': uid,
                'email': user.email
            }
            
        except Exception as e:
            return {'success': False, 'message': f'Token 验证失败: {str(e)}'}
    
    def sign_out(self):
        """用户登出"""
        self.current_user = None
        self.current_user_id = None
        self._sync_enabled = False
    
    def upload_detection_history(self, limit: int = 1000) -> Dict[str, Any]:
        """
        上传检测历史到云端        
        Args:
            limit: 上传记录数量限制
            
        Returns:
            包含成功状态和上传数量的字"        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        if not os.path.exists(DB_PATH):
            return {'success': False, 'message': '本地数据库不存在'}
        
        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT id, url, result, risk_level, detection_time, duration,
                       offline_score, online_score, ai_score, final_score, detail, is_favorite
                FROM detection_history
                ORDER BY detection_time DESC
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            conn.close()
            
            batch = self.db.batch()
            collection = self.db.collection('users').document(self.current_user_id).collection('detection_history')
            
            uploaded_count = 0
            for row in rows:
                doc_ref = collection.document(str(row[0]))
                batch.set(doc_ref, {
                    'url': row[1],
                    'result': row[2],
                    'risk_level': row[3],
                    'detection_time': row[4],
                    'duration': row[5],
                    'offline_score': row[6],
                    'online_score': row[7],
                    'ai_score': row[8],
                    'final_score': row[9],
                    'detail': row[10],
                    'is_favorite': bool(row[11]),
                    'synced_at': datetime.now().isoformat()
                })
                uploaded_count += 1
            
            batch.commit()
            
            self._last_sync_time = datetime.now()
            self._notify_sync_callbacks('upload', uploaded_count)
            
            return {
                'success': True,
                'message': f'成功上传 {uploaded_count} 条记',
                'count': uploaded_count
            }
            
        except Exception as e:
            return {'success': False, 'message': f'上传失败: {str(e)}'}
    
    def download_detection_history(self, merge: bool = True) -> Dict[str, Any]:
        """
        从云端下载检测历史        
        Args:
            merge: 是否与本地数据合            
        Returns:
            包含成功状态和下载数量的字"        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        try:
            collection = self.db.collection('users').document(self.current_user_id).collection('detection_history')
            docs = collection.stream()
            
            downloaded_count = 0
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            
            for doc in docs:
                data = doc.to_dict()
                
                if merge:
                    cursor.execute('SELECT id FROM detection_history WHERE id = ?', (int(doc.id),))
                    if cursor.fetchone():
                        cursor.execute('''
                            UPDATE detection_history SET
                                url = ?, result = ?, risk_level = ?, detection_time = ?,
                                duration = ?, offline_score = ?, online_score = ?, ai_score = ?,
                                final_score = ?, detail = ?, is_favorite = ?
                            WHERE id = ?
                        ''', (
                            data.get('url'),
                            data.get('result'),
                            data.get('risk_level'),
                            data.get('detection_time'),
                            data.get('duration'),
                            data.get('offline_score'),
                            data.get('online_score'),
                            data.get('ai_score'),
                            data.get('final_score'),
                            data.get('detail'),
                            1 if data.get('is_favorite') else 0,
                            int(doc.id)
                        ))
                    else:
                        cursor.execute('''
                            INSERT OR IGNORE INTO detection_history
                            (id, url, result, risk_level, detection_time, duration,
                             offline_score, online_score, ai_score, final_score, detail, is_favorite)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''', (
                            int(doc.id),
                            data.get('url'),
                            data.get('result'),
                            data.get('risk_level'),
                            data.get('detection_time'),
                            data.get('duration'),
                            data.get('offline_score'),
                            data.get('online_score'),
                            data.get('ai_score'),
                            data.get('final_score'),
                            data.get('detail'),
                            1 if data.get('is_favorite') else 0
                        ))
                else:
                    cursor.execute('''
                        INSERT OR REPLACE INTO detection_history
                        (id, url, result, risk_level, detection_time, duration,
                         offline_score, online_score, ai_score, final_score, detail, is_favorite)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        int(doc.id),
                        data.get('url'),
                        data.get('result'),
                        data.get('risk_level'),
                        data.get('detection_time'),
                        data.get('duration'),
                        data.get('offline_score'),
                        data.get('online_score'),
                        data.get('ai_score'),
                        data.get('final_score'),
                        data.get('detail'),
                        1 if data.get('is_favorite') else 0
                    ))
                
                downloaded_count += 1
            
            conn.commit()
            conn.close()
            
            self._last_sync_time = datetime.now()
            self._notify_sync_callbacks('download', downloaded_count)
            
            return {
                'success': True,
                'message': f'成功下载 {downloaded_count} 条记',
                'count': downloaded_count
            }
            
        except Exception as e:
            return {'success': False, 'message': f'下载失败: {str(e)}'}
    
    def upload_settings(self) -> Dict[str, Any]:
        """
        上传设置到云端        
        Returns:
            包含成功状态的字典
        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        try:
            import configparser
            config = configparser.ConfigParser()
            if os.path.exists(CONFIG_FILE):
                config.read(CONFIG_FILE, encoding='utf-8')
            
            settings = {}
            for section in config.sections():
                settings[section] = dict(config[section])
            
            self.db.collection('users').document(self.current_user_id).update({
                'settings': settings,
                'settings_updated_at': datetime.now().isoformat()
            })
            
            return {'success': True, 'message': '设置上传成功'}
            
        except Exception as e:
            return {'success': False, 'message': f'上传失败: {str(e)}'}
    
    def download_settings(self) -> Dict[str, Any]:
        """
        从云端下载设置        
        Returns:
            包含成功状态的字典
        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        try:
            user_doc = self.db.collection('users').document(self.current_user_id).get()
            if not user_doc.exists:
                return {'success': False, 'message': '云端无设置数'}
            
            settings = user_doc.to_dict().get('settings', {})
            
            import configparser
            config = configparser.ConfigParser()
            if os.path.exists(CONFIG_FILE):
                config.read(CONFIG_FILE, encoding='utf-8')
            
            for section, options in settings.items():
                if section not in config:
                    config[section] = {}
                for key, value in options.items():
                    config[section][key] = str(value)
            
            with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                config.write(f)
            
            return {'success': True, 'message': '设置下载成功'}
            
        except Exception as e:
            return {'success': False, 'message': f'下载失败: {str(e)}'}
    
    def upload_whitelist(self) -> Dict[str, Any]:
        """
        上传白名单到云端        
        Returns:
            包含成功状态的字典
        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        if not os.path.exists(DB_PATH):
            return {'success': False, 'message': '本地数据库不存在'}
        
        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT id, feature_value, description, risk_weight, added_time, source
                FROM feature_library
                WHERE feature_type = 'whitelist'
            ''')
            
            rows = cursor.fetchall()
            conn.close()
            
            batch = self.db.batch()
            collection = self.db.collection('users').document(self.current_user_id).collection('whitelist')
            
            existing_docs = collection.stream()
            for doc in existing_docs:
                batch.delete(doc.reference)
            
            for row in rows:
                doc_ref = collection.document(str(row[0]))
                batch.set(doc_ref, {
                    'domain': row[1],
                    'description': row[2] or '',
                    'risk_weight': row[3] or 1.0,
                    'added_time': row[4] or datetime.now().isoformat(),
                    'source': row[5] or '用户添加',
                    'synced_at': datetime.now().isoformat()
                })
            
            batch.commit()
            
            return {
                'success': True,
                'message': f'成功上传 {len(rows)} 条白名单'
            }
            
        except Exception as e:
            return {'success': False, 'message': f'上传失败: {str(e)}'}
    
    def download_whitelist(self) -> Dict[str, Any]:
        """
        从云端下载白名单        
        Returns:
            包含成功状态的字典
        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        try:
            collection = self.db.collection('users').document(self.current_user_id).collection('whitelist')
            docs = collection.stream()
            
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            
            downloaded_count = 0
            for doc in docs:
                data = doc.to_dict()
                
                cursor.execute('''
                    INSERT OR REPLACE INTO feature_library
                    (id, feature_type, feature_value, description, risk_weight, added_time, source)
                    VALUES (?, 'whitelist', ?, ?, ?, ?, ?)
                ''', (
                    int(doc.id),
                    data.get('domain'),
                    data.get('description', ''),
                    data.get('risk_weight', 1.0),
                    data.get('added_time', datetime.now().isoformat()),
                    data.get('source', '云端同步')
                ))
                
                downloaded_count += 1
            
            conn.commit()
            conn.close()
            
            return {
                'success': True,
                'message': f'成功下载 {downloaded_count} 条白名单'
            }
            
        except Exception as e:
            return {'success': False, 'message': f'下载失败: {str(e)}'}
    
    def full_sync(self) -> Dict[str, Any]:
        """
        执行完整同步（上传所有数据）        
        Returns:
            包含同步结果的字"        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        results = {
            'detection_history': self.upload_detection_history(),
            'settings': self.upload_settings(),
            'whitelist': self.upload_whitelist()
        }
        
        success_count = sum(1 for r in results.values() if r.get('success'))
        total_count = len(results)
        
        return {
            'success': success_count == total_count,
            'message': f'同步完成: {success_count}/{total_count} 成功',
            'details': results
        }
    
    def full_restore(self) -> Dict[str, Any]:
        """
        从云端完整恢复数据        
        Returns:
            包含恢复结果的字"        """
        if not self.sync_enabled:
            return {'success': False, 'message': '同步未启'}
        
        results = {
            'detection_history': self.download_detection_history(),
            'settings': self.download_settings(),
            'whitelist': self.download_whitelist()
        }
        
        success_count = sum(1 for r in results.values() if r.get('success'))
        total_count = len(results)
        
        return {
            'success': success_count == total_count,
            'message': f'恢复完成: {success_count}/{total_count} 成功',
            'details': results
        }
    
    def set_sync_enabled(self, enabled: bool):
        """设置同步是否启用"""
        self._sync_enabled = enabled and self.is_authenticated
        
        if self.current_user_id:
            try:
                self.db.collection('users').document(self.current_user_id).update({
                    'sync_enabled': enabled
                })
            except Exception:
                pass
    
    def get_sync_status(self) -> Dict[str, Any]:
        """
        获取同步状态        
        Returns:
            包含同步状态的字典
        """
        return {
            'firebase_available': self.is_available,
            'firebase_configured': self.is_configured,
            'authenticated': self.is_authenticated,
            'sync_enabled': self._sync_enabled,
            'user_id': self.current_user_id,
            'user_email': self.current_user.email if self.current_user else None,
            'last_sync_time': self._last_sync_time.isoformat() if self._last_sync_time else None
        }
    
    def register_sync_callback(self, callback: Callable):
        """注册同步回调函数"""
        self._sync_callbacks.append(callback)
    
    def unregister_sync_callback(self, callback: Callable):
        """注销同步回调函数"""
        if callback in self._sync_callbacks:
            self._sync_callbacks.remove(callback)
    
    def _notify_sync_callbacks(self, action: str, count: int):
        """通知所有回调函数"""
        for callback in self._sync_callbacks:
            try:
                callback(action, count)
            except Exception:
                pass


def get_cloud_sync_manager() -> CloudSyncManager:
    """获取云端同步管理器单例"""
    return CloudSyncManager()


def setup_firebase_config(config_dict: Dict[str, Any], save: bool = True) -> bool:
    """
    设置 Firebase 配置    
    Args:
        config_dict: Firebase 配置字典
        save: 是否保存到文        
    Returns:
        是否设置成功
    """
    required_keys = ['project_id', 'private_key', 'client_email']
    if not all(key in config_dict for key in required_keys):
        return False
    
    if save:
        try:
            with open(FIREBASE_CONFIG_FILE, 'w', encoding='utf-8') as f:
                json.dump(config_dict, f, indent=2)
            return True
        except Exception:
            return False
    
    return True


def remove_firebase_config() -> bool:
    """
    删除 Firebase 配置    
    Returns:
        是否删除成功
    """
    try:
        if os.path.exists(FIREBASE_CONFIG_FILE):
            os.remove(FIREBASE_CONFIG_FILE)
        return True
    except Exception:
        return False
