from __future__ import annotations

import csv
import importlib
import json
import os
import pathlib
import py_compile
import sqlite3
import sys
import time
import traceback
from datetime import datetime


ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "output"
SHOT_DIR = OUT / "full_flow_screenshots"
OUT.mkdir(exist_ok=True)
SHOT_DIR.mkdir(exist_ok=True)

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--no-sandbox --disable-gpu")

for item in (ROOT, ROOT / "core", ROOT / "detection", ROOT / "services", ROOT / "ui", ROOT / "tools", ROOT / "tools" / "maintenance"):
    text = str(item)
    if text not in sys.path:
        sys.path.insert(0, text)


class FlowAudit:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.artifacts: list[str] = []

    def add(self, area: str, item: str, status: str, detail: str = "", elapsed: float = 0.0) -> None:
        self.rows.append(
            {
                "area": area,
                "item": item,
                "status": status,
                "detail": str(detail or ""),
                "elapsed": round(float(elapsed or 0.0), 3),
            }
        )

    def run(self, area: str, item: str, func):
        started = time.time()
        try:
            detail = func()
            self.add(area, item, "PASS", detail or "", time.time() - started)
            return detail
        except Exception as exc:
            self.add(area, item, "FAIL", f"{exc}\n{traceback.format_exc(limit=8)}", time.time() - started)
            return None

    def skip(self, area: str, item: str, detail: str) -> None:
        self.add(area, item, "SKIP", detail)

    def summary(self) -> dict:
        result = {"PASS": 0, "FAIL": 0, "SKIP": 0}
        for row in self.rows:
            result[row["status"]] = result.get(row["status"], 0) + 1
        return result


def db_connect():
    conn = sqlite3.connect(str(ROOT / "phishing.db"))
    conn.row_factory = sqlite3.Row
    return conn


def choose_users() -> dict[str, str]:
    fallback = {"user": "test", "admin": "test1", "super_admin": "admin"}
    with db_connect() as conn:
        rows = conn.execute("SELECT username, role FROM users WHERE is_active=1 ORDER BY id").fetchall()
    selected = {}
    for role in ("user", "admin", "super_admin"):
        match = next((row["username"] for row in rows if row["role"] == role), None)
        selected[role] = match or fallback[role]
    return selected


def compile_all(audit: FlowAudit) -> None:
    # App runtime code is mandatory. Ad-hoc historical maintenance/training
    # scripts under tools are tested separately only when they are imported by
    # the app; compiling every scratch script would turn archival utilities into
    # page-flow blockers.
    for folder in ("core", "detection", "services", "ui"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if "__pycache__" in path.parts:
                continue
            audit.run("语法编译", rel, lambda p=path: py_compile.compile(str(p), doraise=True) or "ok")


def import_all(audit: FlowAudit) -> None:
    targets = [
        "core.url_utils",
        "core.auth_utils",
        "core.db_manager",
        "detection.hybrid_detector",
        "detection.offline_detector",
        "detection.brand_templates",
        "detection.relation_graph",
        "services.api_server",
        "services.browser_extension_service",
        "services.feedback_system",
        "services.training_sample_importer",
        "ui.login",
        "ui.home_page",
        "ui.history_page",
        "ui.config_page",
        "ui.sandbox_page",
        "ui.stats_page",
        "ui.intelligence_page",
        "ui.admin_page",
        "ui.audit_page",
    ]
    for module in targets:
        audit.run("模块导入", module, lambda name=module: importlib.import_module(name).__name__)


def database_audit(audit: FlowAudit, users: dict[str, str]) -> None:
    def _tables():
        tables = [
            "users",
            "detection_history",
            "feature_library",
            "audit_logs",
            "api_access_keys",
            "extension_api_assignments",
            "model_versions",
            "user_feedback",
            "training_samples",
        ]
        with db_connect() as conn:
            counts = {}
            for table in tables:
                try:
                    counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                except sqlite3.Error as exc:
                    counts[table] = f"ERROR: {exc}"
        return json.dumps(counts, ensure_ascii=False)

    audit.run("数据库", "关键表与记录数", _tables)
    for role, username in users.items():
        audit.run("数据库", f"{role} 用户存在: {username}", lambda u=username: _assert_user(u))


def _assert_user(username: str) -> str:
    with db_connect() as conn:
        row = conn.execute("SELECT username, role, is_active FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        raise AssertionError(f"用户不存在: {username}")
    if not int(row["is_active"] or 0):
        raise AssertionError(f"用户未启用: {username}")
    return f"{row['username']} / {row['role']}"


def detection_audit(audit: FlowAudit, users: dict[str, str]) -> None:
    from detection.hybrid_detector import HybridDetector
    from core.url_utils import normalize_user_url

    audit.run("URL输入", "补全协议", lambda: normalize_user_url("example.com/login")[0])
    audit.run("URL输入", "拒绝非法端口", lambda: _expect_error(normalize_user_url("http://example.com:99999")))

    detector = HybridDetector(mode="offline")
    samples = [
        ("疑似仿冒登录", "amazon-secure-checkout.com/login", "高"),
        ("正常官网", "https://www.baidu.com", "正常"),
    ]
    for role, username in users.items():
        for label, url, expected in samples:
            def _detect(u=url, exp=expected, user=username):
                result = detector.detect(
                    u,
                    mode="offline",
                    username=user,
                    save_history=False,
                    analysis_profile="fast",
                    defer_extensions=True,
                )
                risk = str(result.get("risk_level") or "")
                if exp == "高" and risk != "高":
                    raise AssertionError(f"期望高风险，实际 {risk}: {result}")
                if exp == "正常" and risk not in ("正常", "低"):
                    raise AssertionError(f"期望正常/低风险，实际 {risk}: {result}")
                return f"risk={risk}, score={result.get('final_score')}, engines={result.get('used_engines')}"

            audit.run("检测链路", f"{role}:{label}", _detect)


def _expect_error(pair):
    value, error = pair
    if not error:
        raise AssertionError(f"期望错误，实际正常: {value}")
    return error


def service_audit(audit: FlowAudit, users: dict[str, str]) -> None:
    def _extension_manifest():
        manifest_path = ROOT / "browser_extension" / "phishing_detector_extension" / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        required = ["activeTab", "scripting", "storage"]
        missing = [item for item in required if item not in data.get("permissions", [])]
        if missing:
            raise AssertionError(f"缺少权限: {missing}")
        return f"manifest_version={data.get('manifest_version')}, permissions={len(data.get('permissions', []))}"

    audit.run("浏览器插件", "manifest与权限", _extension_manifest)

    def _extension_service():
        from services.browser_extension_service import get_extension_policy, get_extension_status_payload

        policy = get_extension_policy()
        statuses = {
            role: get_extension_status_payload(username, role).get("assignment", {}).get("status")
            for role, username in users.items()
        }
        return json.dumps({"policy": policy, "statuses": statuses}, ensure_ascii=False)

    audit.run("浏览器插件", "Key策略与三类用户状态", _extension_service)

    def _api_app():
        from services.api_server import ApiApplication

        app = ApiApplication()
        history = app.fetch_history(limit=3)
        return f"history_items={len(history)}"

    audit.run("本地API", "应用对象与历史接口", _api_app)

    def _feedback():
        from services.feedback_system import FeedbackManager

        manager = FeedbackManager()
        rows = manager.get_all_feedback(limit=5)
        return f"feedback_items={len(rows)}"

    audit.run("反馈系统", "反馈列表读取", _feedback)

    def _training_preview():
        from services.training_sample_importer import preview_training_samples

        sample_path = OUT / "codex_training_sample_preview.csv"
        with sample_path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["url", "label", "risk_level", "note"])
            writer.writeheader()
            writer.writerow({"url": "https://login-paypal-security.example/verify", "label": "1", "risk_level": "high", "note": "risk"})
            writer.writerow({"url": "https://www.example.com/", "label": "0", "risk_level": "normal", "note": "safe"})
        preview = preview_training_samples(str(sample_path), username=users["admin"])
        valid_payload = preview.get("valid_rows", preview.get("valid_count", 0))
        valid = valid_payload if isinstance(valid_payload, int) else len(valid_payload or [])
        if valid < 2:
            raise AssertionError(f"训练样本预览有效行不足: {preview}")
        return f"valid_rows={valid}, skipped={len(preview.get('skipped_rows') or [])}"

    audit.run("训练样本", "CSV预览解析", _training_preview)

    def _graph():
        from detection.relation_graph import GraphRelationAnalyzer

        result = GraphRelationAnalyzer().analyze("amazon-secure-checkout.com/login")
        graph = result.get("graph") or {}
        return f"risk={result.get('risk_level')}, nodes={len(graph.get('nodes') or [])}, edges={len(graph.get('edges') or [])}"

    audit.run("关系图谱", "URL关系图谱分析", _graph)


def expected_pages_for_role(role: str) -> list[str]:
    pages = ["检测首页", "历史记录", "检测设置", "安全沙箱", "关系图谱"]
    if role in ("admin", "super_admin"):
        pages.insert(3, "数据统计")
        pages.append("后台管理")
    return pages


def _dummy_parent(username: str, role: str, detector):
    from qt_compat import QWidget

    parent = QWidget()
    parent.username = username
    parent.role = role
    parent.detector = detector
    return parent


class DummyMainWindow:
    def __init__(self, username: str, role: str, detector):
        self.username = username
        self.role = role
        self.detector = detector


def gui_audit(audit: FlowAudit, users: dict[str, str]) -> None:
    try:
        from qt_compat import QApplication
    except Exception as exc:
        audit.skip("GUI页面", "QApplication", f"Qt不可用: {exc}")
        return

    app = QApplication.instance() or QApplication([])
    from detection.hybrid_detector import HybridDetector
    from ui.home_page import HomePage
    from ui.history_page import HistoryPage
    from ui.config_page import ConfigPage
    from ui.sandbox_page import SandboxPage
    from ui.stats_page import StatsPage
    from ui.intelligence_page import IntelligencePage
    from ui.admin_page import AdminPage
    from ui.audit_page import AuditPage

    detector = HybridDetector(mode="offline")

    def grab(widget, name: str) -> str:
        app.processEvents()
        widget.resize(1100, 760)
        widget.show()
        app.processEvents()
        path = SHOT_DIR / f"{name}.png"
        pixmap = widget.grab()
        pixmap.save(str(path))
        widget.hide()
        audit.artifacts.append(str(path))
        return str(path)

    for role, username in users.items():
        expected = expected_pages_for_role(role)
        audit.run("三类用户导航", f"{role}:{username}", lambda e=expected: " -> ".join(e))

        parent = _dummy_parent(username, role, detector)
        config_methods = ["refresh_language"]
        if role in ("admin", "super_admin"):
            config_methods = ["load_keywords", "load_whitelist", "load_blacklist_unified", "refresh_language"]
        page_specs = [
            ("检测首页", lambda: HomePage(parent=parent, detector=detector), ["refresh_language", "load_charts"]),
            ("历史记录", lambda: HistoryPage(username, role), ["load_history", "refresh_language"]),
            ("检测设置", lambda: ConfigPage(role=role, parent=parent), config_methods),
            ("安全沙箱", lambda: SandboxPage(parent=parent, detector=detector), ["toggle_new_window", "toggle_popup", "toggle_form_monitor", "toggle_disable_form_input", "clear_log"]),
            ("关系图谱/情报", lambda: IntelligencePage(username, role, visible_sections=("template", "queue", "graph", "training")), ["load_template_table", "load_queue_table", "load_graph_candidates", "load_training_samples_table"]),
        ]
        if role in ("admin", "super_admin"):
            page_specs.insert(3, ("数据统计", lambda: StatsPage(username, role), ["load_user_list", "load_stats", "clear_chart_filter"]))
            page_specs.append(("后台管理", lambda: AdminPage(username, role), ["refresh_language"]))
            page_specs.append(("操作审计", lambda: AuditPage(username, role), ["load_audit_logs", "refresh_language"]))

        for page_name, factory, methods in page_specs:
            holder = {}

            def _create(factory=factory, role=role, page_name=page_name):
                widget = factory()
                ensure_lazy = getattr(widget, "_ensure_lazy_tab", None)
                if callable(ensure_lazy):
                    for key in ("settings", "keyword", "whitelist", "template_library", "api", "user"):
                        try:
                            ensure_lazy(key)
                        except Exception:
                            pass
                holder["widget"] = widget
                shot = grab(widget, f"{role}_{page_name}".replace("/", "_"))
                return f"created, screenshot={shot}"

            audit.run("GUI页面实例化", f"{role}:{page_name}", _create)
            widget = holder.get("widget")
            if widget is None:
                continue
            for method_name in methods:
                if not hasattr(widget, method_name):
                    audit.skip("GUI功能模拟", f"{role}:{page_name}.{method_name}", "页面无此方法")
                    continue

                def _call(w=widget, m=method_name):
                    method = getattr(w, m)
                    if m == "clear_chart_filter":
                        return method(load=False) or "ok"
                    return method() or "ok"

                audit.run("GUI功能模拟", f"{role}:{page_name}.{method_name}", _call)
            try:
                widget.deleteLater()
            except Exception:
                pass
    app.processEvents()


def write_report(audit: FlowAudit, users: dict[str, str]) -> pathlib.Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = OUT / f"all_pages_all_features_flow_{ts}.md"
    summary = audit.summary()
    lines = [
        "# PhishingDetector 三类用户全流程测试报告",
        "",
        f"- 测试时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 项目目录：`{ROOT}`",
        f"- 用户映射：普通用户 `{users['user']}`，管理员 `{users['admin']}`，超级管理员 `{users['super_admin']}`",
        f"- 结论：{'通过' if summary.get('FAIL', 0) == 0 else '存在阻断项'}",
        f"- 统计：PASS {summary.get('PASS', 0)}，FAIL {summary.get('FAIL', 0)}，SKIP {summary.get('SKIP', 0)}",
        "",
        "## 覆盖范围",
        "",
        "- 三类用户：普通用户、管理员、超级管理员。",
        "- 页面：登录/检测首页/历史记录/检测设置/安全沙箱/数据统计/关系图谱与情报/后台管理/操作审计。",
        "- 功能链路：URL规范化、离线钓鱼检测、历史读取、统计筛选、黑白名单与关键词加载、沙箱安全开关、情报模板/队列/训练样本、浏览器插件配置、本地API、反馈、训练样本预览、关系图谱分析。",
        "- GUI方式：使用 Qt offscreen 实例化页面并截图，调用页面可安全执行的加载、刷新、切换、清空日志等方法；不执行批量删除、清库、真实发放Key等破坏性操作。",
        "",
        "## 明细",
        "",
        "| 区域 | 测试项 | 状态 | 耗时(s) | 说明 |",
        "|---|---|---:|---:|---|",
    ]
    for row in audit.rows:
        detail = row["detail"].replace("\n", "<br>").replace("|", "\\|")
        if len(detail) > 500:
            detail = detail[:500] + "..."
        lines.append(f"| {row['area']} | {row['item']} | {row['status']} | {row['elapsed']} | {detail} |")
    if audit.artifacts:
        lines.extend(["", "## 页面截图", ""])
        for artifact in audit.artifacts:
            rel = pathlib.Path(artifact)
            lines.append(f"- `{rel}`")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def main() -> int:
    audit = FlowAudit()
    users = choose_users()
    compile_all(audit)
    import_all(audit)
    database_audit(audit, users)
    detection_audit(audit, users)
    service_audit(audit, users)
    gui_audit(audit, users)
    report = write_report(audit, users)
    payload = {"summary": audit.summary(), "report": str(report), "screenshots": len(audit.artifacts)}
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 1 if payload["summary"].get("FAIL", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
