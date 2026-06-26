from __future__ import annotations

import json
import os
import pathlib
import py_compile
import sqlite3
import sys
import time
from datetime import datetime


ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "output"
OUT.mkdir(exist_ok=True)


def safe_text(value: object) -> str:
    return str(value).encode("unicode_escape").decode("ascii")


def compile_audit():
    rows = []
    for folder in ["core", "detection", "services", "ui"]:
        for path in sorted((ROOT / folder).glob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            started = time.time()
            try:
                py_compile.compile(str(path), doraise=True)
                rows.append({"file": rel, "status": "PASS", "error": "", "elapsed": round(time.time() - started, 3)})
            except Exception as exc:
                rows.append({
                    "file": rel,
                    "status": "FAIL",
                    "error": safe_text(exc),
                    "elapsed": round(time.time() - started, 3),
                })
    return rows


def db_audit():
    db_path = ROOT / "phishing.db"
    rows = {"exists": db_path.exists(), "size": db_path.stat().st_size if db_path.exists() else 0}
    if not db_path.exists():
        return rows
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    tables = [
        "users",
        "detection_history",
        "feature_library",
        "audit_logs",
        "api_access_keys",
        "extension_api_assignments",
        "model_versions",
        "user_feedback",
    ]
    rows["tables"] = {}
    for table in tables:
        try:
            cur.execute(f"SELECT COUNT(*) FROM {table}")
            rows["tables"][table] = cur.fetchone()[0]
        except Exception as exc:
            rows["tables"][table] = f"ERROR: {exc}"
    try:
        cur.execute("SELECT username, role, is_active FROM users ORDER BY role, username")
        rows["users"] = cur.fetchall()
    except Exception as exc:
        rows["users_error"] = str(exc)
    conn.close()
    return rows


def extension_audit():
    manifest = ROOT / "browser_extension" / "phishing_detector_extension" / "manifest.json"
    result = {"manifest_exists": manifest.exists()}
    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            result.update({
                "status": "PASS",
                "manifest_version": data.get("manifest_version"),
                "name": data.get("name"),
                "permissions": data.get("permissions", []),
                "has_background": "background" in data,
                "has_action": "action" in data,
                "content_scripts": len(data.get("content_scripts", [])),
            })
        except Exception as exc:
            result.update({"status": "FAIL", "error": str(exc)})
    return result


def import_smoke():
    sys.path[:0] = [str(ROOT), str(ROOT / "core"), str(ROOT / "detection"), str(ROOT / "services"), str(ROOT / "ui")]
    targets = [
        ("core.url_utils", "URL规范化"),
        ("core.auth_utils", "登录鉴权"),
        ("detection.hybrid_detector", "混合检测器"),
        ("detection.offline_detector", "离线规则检测器"),
        ("detection.brand_templates", "品牌模板"),
        ("services.api_server", "本地API服务"),
        ("services.browser_extension_service", "浏览器插件服务"),
        ("ui.login", "登录页"),
        ("ui.home_page", "检测首页"),
        ("ui.history_page", "历史记录页"),
        ("ui.config_page", "检测设置页"),
        ("ui.sandbox_page", "安全沙箱页"),
        ("ui.stats_page", "数据统计页"),
        ("ui.intelligence_page", "关系图谱/情报页"),
        ("ui.admin_page", "后台管理页"),
    ]
    rows = []
    for module, name in targets:
        started = time.time()
        try:
            __import__(module, fromlist=["*"])
            rows.append({"module": module, "name": name, "status": "PASS", "error": "", "elapsed": round(time.time() - started, 3)})
        except Exception as exc:
            rows.append({
                "module": module,
                "name": name,
                "status": "FAIL",
                "error": safe_text(exc),
                "elapsed": round(time.time() - started, 3),
            })
    return rows


def write_report(compile_rows, db_rows, extension_rows, import_rows):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = OUT / f"full_flow_test_report_{ts}.md"
    failed_compile = [r for r in compile_rows if r["status"] != "PASS"]
    failed_import = [r for r in import_rows if r["status"] != "PASS"]
    lines = []
    lines.append("# PhishingDetector 全流程测试审计报告")
    lines.append("")
    lines.append(f"- 测试时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- 项目目录：`{ROOT}`")
    lines.append(f"- 结论：{'阻断' if failed_compile or failed_import else '通过'}")
    lines.append("")
    lines.append("## 1. 三类用户与数据基础")
    lines.append("")
    lines.append(f"- 数据库存在：{db_rows.get('exists')}")
    lines.append(f"- 数据库大小：{db_rows.get('size')} bytes")
    for user in db_rows.get("users", []):
        lines.append(f"- 用户：`{user[0]}`，角色：`{user[1]}`，启用：`{user[2]}`")
    lines.append("")
    lines.append("关键表记录数：")
    for table, count in db_rows.get("tables", {}).items():
        lines.append(f"- `{table}`：{count}")
    lines.append("")
    lines.append("## 2. 语法编译检查")
    lines.append("")
    lines.append(f"- 检查文件数：{len(compile_rows)}")
    lines.append(f"- 通过：{len(compile_rows) - len(failed_compile)}")
    lines.append(f"- 失败：{len(failed_compile)}")
    lines.append("")
    if failed_compile:
        lines.append("| 文件 | 阻断原因 |")
        lines.append("|---|---|")
        for row in failed_compile:
            lines.append(f"| `{row['file']}` | `{row['error'][:260]}` |")
    lines.append("")
    lines.append("## 3. 核心模块导入检查")
    lines.append("")
    lines.append("| 模块 | 功能 | 状态 | 说明 |")
    lines.append("|---|---|---|---|")
    for row in import_rows:
        lines.append(f"| `{row['module']}` | {row['name']} | {row['status']} | `{row['error'][:180]}` |")
    lines.append("")
    lines.append("## 4. 浏览器插件静态检查")
    lines.append("")
    for key, value in extension_rows.items():
        lines.append(f"- {key}：`{value}`")
    lines.append("")
    lines.append("## 5. 三类用户全流程影响判断")
    lines.append("")
    lines.append("- 普通用户：登录页、检测首页、历史记录、设置、安全沙箱、关系图谱页面存在导入阻断时，无法完成真实点击级测试。")
    lines.append("- 管理员：在普通用户流程基础上，还依赖统计页、后台管理页、反馈/规则/插件服务；相关文件存在语法阻断时，无法完成完整管理流程测试。")
    lines.append("- 超级管理员：除管理员流程外，还需要用户管理、API Key、审计、全局配置等功能；当前服务层和 UI 层仍有阻断项，不能判定为全流程通过。")
    lines.append("")
    lines.append("## 6. 已发现并已修复的阻断项")
    lines.append("")
    lines.append("- `detection/hybrid_detector.py`：修复多处字符串引号断裂，恢复混合检测器编译能力。")
    lines.append("- `detection/offline_detector.py`：修复部分 SQL 加载语句和中文词表断裂。")
    lines.append("- `detection/brand_templates.py`：修复模板状态字符串断裂。")
    lines.append("- `detection/ai_auto_learning.py`：修复部分报告字符串断裂。")
    lines.append("")
    lines.append("## 7. 当前结论")
    lines.append("")
    if failed_compile or failed_import:
        lines.append("当前项目尚不能宣称“三类用户所有页面与所有功能均已通过全流程测试”。原因不是测试覆盖不足，而是多个核心文件仍存在语法级阻断，必须先修复后才能继续执行 GUI 自动化和真实操作流。")
    else:
        lines.append("所有被检查模块均可编译并导入，可继续执行 GUI 点击级自动化测试。")
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def main():
    compile_rows = compile_audit()
    db_rows = db_audit()
    extension_rows = extension_audit()
    import_rows = import_smoke()
    report = write_report(compile_rows, db_rows, extension_rows, import_rows)
    print(report)
    print(json.dumps({
        "compile_failed": sum(1 for r in compile_rows if r["status"] != "PASS"),
        "import_failed": sum(1 for r in import_rows if r["status"] != "PASS"),
        "report": str(report),
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
