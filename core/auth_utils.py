"""认证、密码策略与审计日志工具"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 10

AUDIT_ACTION_LABELS = {
    'login_success': '登录成功',
    'login_failed': '登录失败',
    'register_success': '注册成功',
    'register_failed': '注册失败',
    'user_add': '新增用户',
    'user_add_failed': '新增用户失败',
    'user_edit': '编辑用户',
    'user_edit_failed': '编辑用户失败',
    'user_toggle': '启用/禁用用户',
    'user_delete': '删除用户',
    'dataset_prepare_start': '开始准备训练数',
    'dataset_prepare_success': '训练数据准备完成',
    'dataset_prepare_failed': '训练数据准备失败',
    'dataset_prepare_cancelled': '训练数据准备取消',
    'training_start': '开始训练模',
    'training_finish': '训练完成',
    'training_failed': '训练失败',
    'training_cancelled': '训练取消',
    'training_report_export': '导出训练报告',
    'extension_policy_update': '更新浏览器扩展配置策',
    'extension_api_request': '提交浏览器扩API Key 申请',
    'extension_api_issue': '发放浏览器扩API Key',
    'extension_api_auto_issue': '自动发放浏览器扩API Key',
    'extension_api_reject': '拒绝浏览器扩API Key 申请',
    'extension_api_revoke': '撤销浏览器扩API Key',
}


def get_db_connection():
    return sqlite3.connect(DB_PATH)


def ensure_auth_schema(conn: Optional[sqlite3.Connection] = None) -> None:
    close_conn = False
    if conn is None:
        conn = get_db_connection()
        close_conn = True
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(users)")
    columns = {row[1] for row in cursor.fetchall()}
    migrations = {
        'failed_attempts': "ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0",
        'locked_until': "ALTER TABLE users ADD COLUMN locked_until TIMESTAMP",
        'last_failed_login': "ALTER TABLE users ADD COLUMN last_failed_login TIMESTAMP",
    }
    for column, statement in migrations.items():
        if column not in columns:
            cursor.execute(statement)
    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS audit_logs
        (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT NOT NULL,
            detail TEXT,
            success INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        '''
    )
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_username ON audit_logs(username)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at)')
    audit_columns = {row[1] for row in cursor.execute("PRAGMA table_info(audit_logs)").fetchall()}
    if 'actor_role' not in audit_columns:
        cursor.execute("ALTER TABLE audit_logs ADD COLUMN actor_role TEXT")
        audit_columns.add('actor_role')
    if 'actor_role' in audit_columns:
        cursor.execute(
            '''
            UPDATE audit_logs
            SET actor_role = (
                SELECT role FROM users WHERE users.username = audit_logs.username
            )
            WHERE (actor_role IS NULL OR actor_role = '')
              AND username IS NOT NULL
              AND username != ''
            '''
        )
    cursor.execute("SELECT COUNT(*) FROM users WHERE role='super_admin'")
    super_admin_count = int((cursor.fetchone() or [0])[0] or 0)
    if super_admin_count <= 1:
        cursor.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_single_super_admin "
            "ON users(role) WHERE role='super_admin'"
        )
    conn.commit()
    if close_conn:
        conn.close()


def evaluate_password_strength(password: str) -> Tuple[bool, str]:
    text = str(password or '')
    if len(text) < 8:
        return False, '密码长度至少 8 位'
    if len(text) > 64:
        return False, '密码长度不能超过 64 位'
    if not any(char.isupper() for char in text):
        return False, '密码至少包含 1 个大写字母'
    if not any(char.islower() for char in text):
        return False, '密码至少包含 1 个小写字母'
    if not any(char.isdigit() for char in text):
        return False, '密码至少包含 1 个数字'
    if not any(not char.isalnum() for char in text):
        return False, '密码至少包含 1 个特殊字符'
    return True, '强'


def describe_password_strength(password: str) -> str:
    ok, _message = evaluate_password_strength(password)
    if ok:
        return '强'
    if len(password or '') >= 6:
        return '中'
    return '弱'

def log_audit_event(
    username: str,
    action: str,
    detail: str = '',
    success: bool = True,
    actor_role: Optional[str] = None,
    conn: Optional[sqlite3.Connection] = None,
) -> None:
    close_conn = False
    if conn is None:
        conn = get_db_connection()
        close_conn = True
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        resolved_role = str(actor_role or '').strip()
        if not resolved_role and username:
            cursor.execute('SELECT role FROM users WHERE username=?', (username,))
            row = cursor.fetchone()
            resolved_role = str(row[0]).strip() if row and row[0] else ''
        cursor.execute(
            'INSERT INTO audit_logs (username, actor_role, action, detail, success) VALUES (?, ?, ?, ?, ?)',
            (username or '', resolved_role, action, detail, 1 if success else 0),
        )
        conn.commit()
    finally:
        if close_conn:
            conn.close()


def get_login_state(username: str) -> Dict[str, Optional[str]]:
    conn = get_db_connection()
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        cursor.execute(
            '''
            SELECT failed_attempts, locked_until, is_active
            FROM users
            WHERE username=?
            ''',
            (username,),
        )
        row = cursor.fetchone()
        if not row:
            return {'exists': False, 'failed_attempts': 0, 'locked_until': None, 'is_active': None}
        failed_attempts, locked_until, is_active = row
        return {
            'exists': True,
            'failed_attempts': int(failed_attempts or 0),
            'locked_until': locked_until,
            'is_active': int(is_active) if is_active is not None else None,
        }
    finally:
        conn.close()


def parse_locked_until(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        try:
            return datetime.strptime(str(value), '%Y-%m-%d %H:%M:%S')
        except ValueError:
            return None


def is_account_locked(username: str) -> Tuple[bool, Optional[int]]:
    state = get_login_state(username)
    locked_until = parse_locked_until(state.get('locked_until'))
    if not locked_until:
        return False, None
    if locked_until <= datetime.now():
        clear_login_failures(username)
        return False, None
    remaining = max(1, int((locked_until - datetime.now()).total_seconds() // 60) + 1)
    return True, remaining


def record_failed_login(username: str, detail: str = '用户名或密码错误') -> None:
    conn = get_db_connection()
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        cursor.execute(
            'SELECT failed_attempts FROM users WHERE username=?',
            (username,),
        )
        row = cursor.fetchone()
        if row:
            failed_attempts = int(row[0] or 0) + 1
            locked_until = None
            if failed_attempts >= MAX_FAILED_ATTEMPTS:
                locked_until = (datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)).strftime('%Y-%m-%d %H:%M:%S')
                failed_attempts = MAX_FAILED_ATTEMPTS
            cursor.execute(
                '''
                UPDATE users
                SET failed_attempts=?, locked_until=?, last_failed_login=datetime('now')
                WHERE username=?
                ''',
                (failed_attempts, locked_until, username),
            )
            conn.commit()
        log_audit_event(username, 'login_failed', detail, success=False, conn=conn)
    finally:
        conn.close()


def clear_login_failures(username: str) -> None:
    conn = get_db_connection()
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        cursor.execute(
            '''
            UPDATE users
            SET failed_attempts=0, locked_until=NULL
            WHERE username=?
            ''',
            (username,),
        )
        conn.commit()
    finally:
        conn.close()


def record_successful_login(username: str) -> None:
    conn = get_db_connection()
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        cursor.execute(
            '''
            UPDATE users
            SET failed_attempts=0, locked_until=NULL, last_login=datetime('now')
            WHERE username=?
            ''',
            (username,),
        )
        conn.commit()
        log_audit_event(username, 'login_success', '登录成功', success=True, conn=conn)
    finally:
        conn.close()


def export_audit_logs(path: str) -> int:
    conn = get_db_connection()
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        cursor.execute(
            '''
            SELECT username, action, detail, success, created_at
            FROM audit_logs
            ORDER BY created_at DESC, id DESC
            '''
        )
        rows = cursor.fetchall()
    finally:
        conn.close()
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('系统审计日志\n\n')
        for username, action, detail, success, created_at in rows:
            handle.write(f'[{created_at}] {username or "-"} | {action} | {"成功" if success else "失败"} | {detail or "-"}\n')
    return len(rows)


def resolve_audit_action_label(action: str) -> str:
    key = str(action or '').strip()
    return AUDIT_ACTION_LABELS.get(key, key or '未命名操')


def _audit_scope_clause(viewer_role: str, viewer_username: str) -> Tuple[str, List[str]]:
    role = str(viewer_role or '').strip()
    username = str(viewer_username or '').strip()
    if role == 'super_admin':
        return '1=1', []
    if role == 'admin':
        return "(audit_logs.username = ? OR COALESCE(audit_logs.actor_role, users.role, '') = 'user')", [username]
    return 'audit_logs.username = ?', [username]


def fetch_audit_logs(
    viewer_role: str,
    viewer_username: str,
    *,
    action_filter: str = 'all',
    success_filter: str = 'all',
    keyword: str = '',
    limit: int = 300,
) -> List[Dict[str, object]]:
    conn = get_db_connection()
    try:
        ensure_auth_schema(conn)
        cursor = conn.cursor()
        scope_sql, scope_params = _audit_scope_clause(viewer_role, viewer_username)
        conditions = [scope_sql]
        params: List[object] = list(scope_params)

        action_key = str(action_filter or 'all').strip()
        if action_key and action_key != 'all':
            conditions.append('audit_logs.action = ?')
            params.append(action_key)

        success_key = str(success_filter or 'all').strip()
        if success_key == 'success':
            conditions.append('audit_logs.success = 1')
        elif success_key == 'failed':
            conditions.append('audit_logs.success = 0')

        keyword_text = str(keyword or '').strip()
        if keyword_text:
            like_text = f'%{keyword_text}%'
            conditions.append('(audit_logs.username LIKE ? OR audit_logs.action LIKE ? OR audit_logs.detail LIKE ?)')
            params.extend([like_text, like_text, like_text])

        params.append(max(1, int(limit or 300)))
        cursor.execute(
            f'''
            SELECT audit_logs.id,
                   audit_logs.created_at,
                   audit_logs.username,
                   COALESCE(audit_logs.actor_role, users.role, '') AS actor_role,
                   audit_logs.action,
                   audit_logs.detail,
                   audit_logs.success
            FROM audit_logs
            LEFT JOIN users ON users.username = audit_logs.username
            WHERE {' AND '.join(conditions)}
            ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
            LIMIT ?
            ''',
            params,
        )
        rows = []
        for row in cursor.fetchall():
            rows.append(
                {
                    'id': row[0],
                    'created_at': row[1],
                    'username': row[2] or '',
                    'actor_role': row[3] or '',
                    'action': row[4] or '',
                    'action_label': resolve_audit_action_label(row[4]),
                    'detail': row[5] or '',
                    'success': bool(row[6]),
                }
            )
        return rows
    finally:
        conn.close()


def export_scoped_audit_logs(
    path: str,
    viewer_role: str,
    viewer_username: str,
    *,
    action_filter: str = 'all',
    success_filter: str = 'all',
    keyword: str = '',
    limit: int = 5000,
) -> int:
    rows = fetch_audit_logs(
        viewer_role,
        viewer_username,
        action_filter=action_filter,
        success_filter=success_filter,
        keyword=keyword,
        limit=limit,
    )
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('后台操作审计日志\n\n')
        for item in rows:
            actor = item.get('username') or '-'
            actor_role = item.get('actor_role') or '-'
            outcome = '成功' if item.get('success') else '失败'
            handle.write(
                f'[{item.get("created_at")}] {actor} ({actor_role}) | '
                f'{item.get("action_label")} | {outcome} | {item.get("detail") or "-"}\n'
            )
    return len(rows)
