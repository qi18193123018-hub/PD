"""URL 规范化与校验工具。"""

from __future__ import annotations

import re
from typing import Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {'http', 'https'}
_HOST_PATTERN = re.compile(r'^[A-Za-z0-9.-]+$')
_SCHEME_PATTERN = re.compile(r'^[A-Za-z][A-Za-z0-9+.-]*://')


def normalize_user_url(url: str, default_scheme: str = 'http') -> Tuple[str, Optional[str]]:
    """标准化并校验用户输入的 URL。"""
    text = str(url or '').strip()
    if not text:
        return '', '网址不能为空。'
    if len(text) > MAX_URL_LENGTH:
        return '', f'网址长度不能超过 {MAX_URL_LENGTH} 个字符。'
    if any(char.isspace() for char in text):
        return '', '网址中不能包含空格或换行。'
    if not _SCHEME_PATTERN.match(text):
        text = f'{default_scheme}://{text}'
    try:
        parts = urlsplit(text)
    except ValueError:
        return '', '网址格式无效。'
    scheme = (parts.scheme or default_scheme).lower()
    if scheme not in ALLOWED_SCHEMES:
        return '', '仅支持 http 或 https 协议。'
    host = (parts.hostname or '').strip().lower()
    if not host:
        return '', '网址缺少主机名。'
    if len(host) > 253 or host.startswith('.') or host.endswith('.'):
        return '', '网址主机名无效。'
    if not _HOST_PATTERN.fullmatch(host):
        return '', '网址主机名包含非法字符。'
    if '.' not in host and host != 'localhost':
        return '', '网址主机名格式不完整。'
    try:
        port = parts.port
    except ValueError:
        return '', '\u7f51\u5740\u7aef\u53e3\u65e0\u6548\u3002'
    netloc = host
    if port:
        if port < 1 or port > 65535:
            return '', '网址端口无效。'
        if not ((scheme == 'http' and port == 80) or (scheme == 'https' and port == 443)):
            netloc = f'{host}:{port}'
    path = parts.path or '/'
    if path != '/' and path.endswith('/'):
        path = path.rstrip('/')
    normalized = urlunsplit((scheme, netloc, path, parts.query, ''))
    return normalized, None


def coerce_user_url(url: str, default_scheme: str = 'http') -> str:
    """仅返回标准化后的 URL；无效时返回空字符串。"""
    normalized, error = normalize_user_url(url, default_scheme=default_scheme)
    return normalized if not error else ''
