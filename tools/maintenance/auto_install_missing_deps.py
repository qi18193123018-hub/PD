#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Auto install missing/broken dependencies for PhishingDetector.

Usage:
    python auto_install_missing_deps.py
    python auto_install_missing_deps.py --no-ai
    python auto_install_missing_deps.py --python .venv\Scripts\python.exe
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass
class Dependency:
    name: str
    module: str
    pip_spec: str
    required: bool = True
    category: str = 'core'
    install_group: str = 'default'


CORE_DEPS: List[Dependency] = [
    Dependency('PySide6', 'PySide6', 'PySide6>=6.10.2', True, 'core'),
    Dependency('qt-material', 'qt_material', 'qt-material>=2.17', True, 'core'),
    Dependency('requests', 'requests', 'requests>=2.31.0', True, 'core'),
    Dependency('matplotlib', 'matplotlib', 'matplotlib>=3.8.0', True, 'core'),
    Dependency('numpy', 'numpy', 'numpy>=1.26.0', True, 'core'),
    Dependency('scikit-learn', 'sklearn', 'scikit-learn>=1.3.0', True, 'core'),
    Dependency('joblib', 'joblib', 'joblib>=1.3.0', True, 'core'),
    Dependency('xgboost', 'xgboost', 'xgboost>=2.0.0', True, 'core'),
    Dependency('vispy', 'vispy', 'vispy>=0.16.1', True, 'core'),
    Dependency('PyOpenGL', 'OpenGL', 'PyOpenGL>=3.1.10', True, 'core'),
    Dependency('mplcursors', 'mplcursors', 'mplcursors>=0.7', True, 'core'),
    Dependency('cryptography', 'cryptography', 'cryptography>=46.0.0', True, 'core'),
    Dependency('Pillow', 'PIL', 'Pillow>=11.3.0', True, 'core'),
    Dependency('scikit-image', 'skimage', 'scikit-image>=0.25.2', True, 'core'),
    Dependency('networkx', 'networkx', 'networkx>=3.5', True, 'core'),
    Dependency('beautifulsoup4', 'bs4', 'beautifulsoup4', True, 'core'),
    Dependency('pandas', 'pandas', 'pandas', True, 'core'),
    Dependency('playwright', 'playwright', 'playwright>=1.54.0', True, 'core'),
    Dependency('ucimlrepo', 'ucimlrepo', 'ucimlrepo', False, 'core'),
]

AI_DEPS: List[Dependency] = [
    Dependency('torch', 'torch', 'torch>=2.2.0,<2.8', True, 'ai', install_group='torch'),
    Dependency('torch-geometric', 'torch_geometric', 'torch_geometric>=2.7.0', False, 'ai'),
    Dependency('transformers', 'transformers', 'transformers>=4.44.0,<4.50', True, 'ai'),
]

OPTIONAL_DEPS: List[Dependency] = [
    Dependency('fuzzywuzzy', 'fuzzywuzzy', 'fuzzywuzzy>=0.18.0', False, 'optional'),
    Dependency('python-Levenshtein', 'Levenshtein', 'python-Levenshtein>=0.25.0', False, 'optional'),
]

DEFAULT_INDEX_URL = 'https://pypi.tuna.tsinghua.edu.cn/simple'
TORCH_INDEX_URL = 'https://download.pytorch.org/whl/cpu'


def run_cmd(cmd: List[str], env: Optional[dict] = None) -> Tuple[int, str]:
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding='utf-8',
        errors='replace',
        env=env,
    )
    return proc.returncode, proc.stdout


def module_check(python_exe: str, module_name: str) -> Tuple[bool, str]:
    check_code = "import importlib; importlib.import_module(%r); print('ok')" % module_name
    env = os.environ.copy()
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    code, output = run_cmd([python_exe, '-c', check_code], env=env)
    if code == 0:
        return True, 'ok'
    lines = output.strip().splitlines()
    tail = lines[-1] if lines else 'unknown import error'
    return False, tail[:300]


def install_dep(python_exe: str, dep: Dependency, index_url: str, upgrade: bool, force_reinstall: bool) -> Tuple[bool, str]:
    env = os.environ.copy()
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'

    cmd = [python_exe, '-m', 'pip', 'install', dep.pip_spec]
    if upgrade:
        cmd.append('--upgrade')
    if force_reinstall:
        cmd.append('--force-reinstall')

    if dep.install_group == 'torch':
        cmd.extend(['--index-url', TORCH_INDEX_URL, '--extra-index-url', index_url])
    else:
        cmd.extend(['-i', index_url])

    code, output = run_cmd(cmd, env=env)
    return code == 0, output


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Auto install missing dependencies')
    parser.add_argument('--python', default=sys.executable, help='Target python executable')
    parser.add_argument('--index-url', default=DEFAULT_INDEX_URL, help='PIP index URL')
    parser.add_argument('--no-ai', action='store_true', help='Skip AI dependencies')
    parser.add_argument('--with-optional', action='store_true', help='Install optional acceleration deps')
    parser.add_argument('--upgrade', action='store_true', help='Use --upgrade when installing')
    parser.add_argument('--force', action='store_true', help='Use --force-reinstall for broken deps')
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    python_exe = os.path.abspath(args.python)

    print('=' * 70)
    print('Dependency Auto Installer')
    print('=' * 70)
    print(f'Target Python: {python_exe}')
    print(f'Index URL: {args.index_url}')

    deps = list(CORE_DEPS)
    if not args.no_ai:
        deps.extend(AI_DEPS)
    if args.with_optional:
        deps.extend(OPTIONAL_DEPS)

    missing_or_broken: List[Tuple[Dependency, str]] = []
    print('\n[1/3] Checking dependencies...')
    for dep in deps:
        ok, msg = module_check(python_exe, dep.module)
        if ok:
            print(f'  [OK] {dep.name}')
        else:
            missing_or_broken.append((dep, msg))
            level = 'REQ' if dep.required else 'OPT'
            print(f'  [{level}] {dep.name} -> {msg}')

    if not missing_or_broken:
        print('\nAll selected dependencies are healthy.')
        return 0

    failed: List[Tuple[Dependency, str]] = []
    print('\n[2/3] Installing missing/broken dependencies...')
    for dep, reason in missing_or_broken:
        reinstall = args.force or ('ImportError' not in reason)
        print(f'\n  Installing {dep.name} ({dep.pip_spec})')
        ok, out = install_dep(python_exe, dep, args.index_url, args.upgrade, reinstall)
        if ok:
            print(f'  [OK] Installed {dep.name}')
        else:
            failed.append((dep, out))
            print(f'  [FAIL] Install failed: {dep.name}')
            for line in out.splitlines()[-18:]:
                print('  ' + line)

    verify_failed: List[Tuple[Dependency, str]] = []
    print('\n[3/3] Verifying installation...')
    for dep in deps:
        ok, msg = module_check(python_exe, dep.module)
        if ok:
            print(f'  [OK] {dep.name}')
        else:
            verify_failed.append((dep, msg))
            print(f'  [FAIL] {dep.name} -> {msg}')

    print('\n' + '=' * 70)
    if failed or verify_failed:
        print('Dependency installation completed with remaining issues.')
        if failed:
            print('Install failures:')
            for dep, _ in failed:
                print(f'  - {dep.name}')
        if verify_failed:
            print('Verification failures:')
            for dep, msg in verify_failed:
                print(f'  - {dep.name}: {msg}')
        return 1

    print('Dependency installation completed successfully.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
