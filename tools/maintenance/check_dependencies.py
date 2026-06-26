#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dependency and resource checker for PhishingDetector."""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path


if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass


ROOT = Path(__file__).resolve().parents[2]

CHECKS = {
    "核心依赖": [
        ("PySide6", "PySide6", "GUI 框架"),
        ("PySide6.QtWebEngineWidgets", "PySide6", "安全沙箱 WebEngine"),
        ("qt_material", "qt-material", "主题样式"),
        ("requests", "requests", "HTTP 请求"),
        ("matplotlib", "matplotlib", "图表"),
        ("numpy", "numpy", "数值计算"),
        ("sklearn", "scikit-learn", "机器学习"),
        ("joblib", "joblib", "模型加载"),
        ("xgboost", "xgboost", "XGBoost 模型"),
        ("PIL", "Pillow", "图像处理"),
        ("skimage", "scikit-image", "视觉特征"),
        ("networkx", "networkx", "关系图谱"),
        ("bs4", "beautifulsoup4", "HTML 解析"),
        ("pandas", "pandas", "数据处理"),
        ("playwright", "playwright", "动态行为分析"),
        ("cryptography", "cryptography", "加密配置"),
    ],
    "AI 依赖": [
        ("torch", "torch", "深度学习"),
        ("torch_geometric", "torch_geometric", "GNN 图模型"),
        ("transformers", "transformers", "文本模型"),
    ],
    "可选加速": [
        ("fuzzywuzzy", "fuzzywuzzy", "字符串相似度"),
        ("Levenshtein", "python-Levenshtein", "编辑距离加速"),
    ],
}

RESOURCES = [
    ("SQLite 数据库", ROOT / "phishing.db", True),
    ("配置文件", ROOT / "config.ini", True),
    ("品牌模板", ROOT / "brand_templates.json", True),
    ("融合模型", ROOT / "ai_training" / "models" / "phishing_detector_ml_fused.pkl", True),
    ("特征缩放器", ROOT / "ai_training" / "models" / "scaler_fused.pkl", True),
    ("浏览器插件 manifest", ROOT / "browser_extension" / "phishing_detector_extension" / "manifest.json", True),
    ("API Key 示例", ROOT / "config" / "api_keys.example.json", False),
]


def check_import(module_name: str) -> tuple[bool, str]:
    try:
        module = importlib.import_module(module_name)
        return True, str(getattr(module, "__version__", "ok"))
    except Exception as exc:
        return False, str(exc)[:180]


def main() -> int:
    print("=" * 72)
    print("PhishingDetector 依赖与资源检查")
    print("=" * 72)
    print(f"项目目录: {ROOT}")
    print(f"Python: {sys.version.split()[0]} ({sys.executable})")

    failures: list[str] = []
    for group, deps in CHECKS.items():
        print(f"\n[{group}]")
        for module_name, pip_name, description in deps:
            ok, detail = check_import(module_name)
            status = "OK" if ok else "FAIL"
            print(f"  [{status}] {module_name:<30} {description} ({detail})")
            if not ok:
                failures.append(f"{pip_name}: {detail}")

    print("\n[关键资源]")
    for name, path, required in RESOURCES:
        exists = path.exists()
        status = "OK" if exists else ("FAIL" if required else "WARN")
        detail = f"{path}"
        if exists and path.is_file():
            detail += f" ({path.stat().st_size / 1024 / 1024:.1f} MB)"
        print(f"  [{status}] {name:<20} {detail}")
        if required and not exists:
            failures.append(f"{name}: missing {path}")

    print("\n" + "=" * 72)
    if failures:
        print("检查未通过。建议先运行: run_direct.bat")
        for item in failures:
            print(f"  - {item}")
        return 1

    print("检查通过，依赖和关键资源可用。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
