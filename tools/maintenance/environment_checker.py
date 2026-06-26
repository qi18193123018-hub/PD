#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
环境检测程序
"""

import sys
import os
import subprocess
import importlib
import pkg_resources

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for rel in ('', 'core', 'ui', 'detection', 'services'):
    path = os.path.join(BASE_DIR, rel) if rel else BASE_DIR
    if path not in sys.path:
        sys.path.insert(0, path)

from qt_compat import Qt, QTimer
from qt_compat import QApplication, QFrame, QGridLayout, QHBoxLayout, QLabel, QMainWindow, QMessageBox, QPushButton, QScrollArea, QTextEdit, QVBoxLayout, QWidget
from qt_compat import QFont, QPalette, QColor, QIcon

# ====================== 检测项配置 ======================
# 所有依赖库（按功能分组）
REQUIRED_PACKAGES = {
    '基础': ['PySide6', 'requests'],
    '检测核心': ['difflib', 're', 'urllib'],
    '数据库': ['sqlite3'],
    '报告导出': ['csv', 'fpdf2'],
    '图表渲染': ['matplotlib', 'seaborn', 'pyqtgraph'],
    '模型训练（可选）': ['pandas', 'numpy', 'scikit_learn', 'transformers', 'peft'],
    '加密': ['cryptography']
}

# 需要特别检测是否可导入的库（某些库安装名与导入名不同）
SPECIAL_IMPORTS = {
    'sklearn': 'scikit_learn',  # pip install scikit-learn, 但 import sklearn
    'PySide6': 'PySide6',
    'requests': 'requests',
    'fpdf': 'fpdf2',  # pip install fpdf2, 但 import fpdf
    'cryptography': 'cryptography',
    'peft': 'peft',
    'transformers': 'transformers',
}

# 项目目录下需要存在的关键资源
REQUIRED_RESOURCES = {
    'database': 'phishing.db',  # SQLite数据库文件
    'api_key_file': 'config/api_keys.json',  # API密钥配置文件
}


# ====================== 科技风弹窗界面 ======================
class EnvCheckerWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("⚡ 环境检测工具 · 钓鱼链接检测毕设")
        self.setFixedSize(900, 700)
        self.setStyleSheet(self.get_dark_style())  # 深色科技风主题
        self.center_window()

        # 存储检测结果列表，每个元素为 (检测项名称, 状态, 修复命令, 详细说明)
        self.check_results = []

        # 主布局
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)
        layout.setSpacing(15)

        # 标题
        title_label = QLabel("🛡️ 毕业设计 · 前置环境自动检测")
        title_label.setFont(QFont("Microsoft YaHei", 16, QFont.Bold))
        title_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(title_label)

        # 检测结果滚动区域
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll_content = QWidget()
        self.result_layout = QVBoxLayout(scroll_content)
        self.result_layout.setSpacing(8)
        scroll.setWidget(scroll_content)
        layout.addWidget(scroll)

        # 修复命令显示区域
        cmd_frame = QFrame()
        cmd_frame.setFrameShape(QFrame.StyledPanel)
        cmd_layout = QVBoxLayout(cmd_frame)
        cmd_layout.setContentsMargins(10, 10, 10, 10)

        cmd_title = QLabel("📋 一键修复命令")
        cmd_title.setFont(QFont("Microsoft YaHei", 12, QFont.Bold))
        cmd_layout.addWidget(cmd_title)

        self.cmd_text = QTextEdit()
        self.cmd_text.setFont(QFont("Consolas", 10))
        self.cmd_text.setMaximumHeight(100)
        self.cmd_text.setReadOnly(True)
        self.cmd_text.setPlaceholderText("选中上方未通过项，这里会显示对应的修复命令...")
        cmd_layout.addWidget(self.cmd_text)

        layout.addWidget(cmd_frame)

        # 底部按钮
        btn_layout = QHBoxLayout()
        self.retest_btn = QPushButton("🔄 重新检测")
        self.retest_btn.setFont(QFont("Microsoft YaHei", 11))
        self.retest_btn.setMinimumHeight(40)
        self.retest_btn.clicked.connect(self.run_checks)

        self.exit_btn = QPushButton("❌ 退出")
        self.exit_btn.setFont(QFont("Microsoft YaHei", 11))
        self.exit_btn.setMinimumHeight(40)
        self.exit_btn.clicked.connect(self.close)

        btn_layout.addWidget(self.retest_btn)
        btn_layout.addWidget(self.exit_btn)
        layout.addLayout(btn_layout)

        # 启动时立即执行一次检测
        QTimer.singleShot(100, self.run_checks)

    def center_window(self):
        """窗口居中显示"""
        qr = self.frameGeometry()
        cp = QApplication.desktop().availableGeometry().center()
        qr.moveCenter(cp)
        self.move(qr.topLeft())

    def get_dark_style(self):
        """深蓝科技风样式表"""
        return """
        QMainWindow {
            background-color: #0a1928;
        }
        QLabel {
            color: #e0f2fe;
        }
        QFrame {
            background-color: #1e2f3f;
            border-radius: 8px;
            border: 1px solid #2a4055;
        }
        QPushButton {
            background-color: #0e5a8a;
            color: white;
            border: none;
            border-radius: 5px;
            padding: 8px 16px;
            font-weight: bold;
        }
        QPushButton:hover {
            background-color: #1a7ab0;
        }
        QPushButton:pressed {
            background-color: #0c4e78;
        }
        QTextEdit {
            background-color: #0a1a26;
            color: #d4f0ff;
            border: 1px solid #2e6b8f;
            border-radius: 5px;
            font-family: Consolas;
        }
        QScrollArea {
            border: none;
            background-color: transparent;
        }
        QWidget {
            background-color: transparent;
        }
        """

    def add_result_item(self, name, status, fix_cmd, detail):
        """动态添加一条检测结果显示"""
        frame = QFrame()
        frame.setFrameShape(QFrame.StyledPanel)
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(15, 8, 15, 8)

        # 状态图标
        icon_label = QLabel()
        icon_label.setFixedSize(24, 24)
        if status == 'pass':
            icon_label.setText("✔")
            icon_label.setStyleSheet("color: #4caf50; font-size: 18px;")
        elif status == 'fail':
            icon_label.setText("❌")
            icon_label.setStyleSheet("color: #f44336; font-size: 18px;")
        else:
            icon_label.setText("⚠")
            icon_label.setStyleSheet("color: #ff9800; font-size: 18px;")

        # 检测项名称
        name_label = QLabel(name)
        name_label.setFont(QFont("Microsoft YaHei", 10))
        name_label.setStyleSheet("color: #e0f2fe;")
        name_label.setMinimumWidth(200)

        # 详细信息
        detail_label = QLabel(detail)
        detail_label.setFont(QFont("Microsoft YaHei", 9))
        detail_label.setStyleSheet("color: #a0c4d7;")
        detail_label.setWordWrap(True)

        # 修复命令（隐藏，通过点击传递）
        cmd_data = fix_cmd

        layout.addWidget(icon_label)
        layout.addWidget(name_label)
        layout.addWidget(detail_label, 1)

        # 如果是失败项，添加“复制命令”按钮
        if status == 'fail' and fix_cmd:
            copy_btn = QPushButton("📋 复制命令")
            copy_btn.setStyleSheet("background-color: #2a5a7a; padding: 5px 10px; font-size: 9pt;")
            copy_btn.clicked.connect(lambda checked, cmd=cmd_data: self.copy_command(cmd))
            layout.addWidget(copy_btn)

        # 点击整条记录也可在下方显示修复命令
        frame.mousePressEvent = lambda event, cmd=cmd_data, name=name: self.show_fix_command(cmd, name)

        self.result_layout.addWidget(frame)
        self.check_results.append((name, status, fix_cmd, detail))

    def copy_command(self, cmd):
        """复制命令到剪贴板"""
        clipboard = QApplication.clipboard()
        clipboard.setText(cmd)
        # 临时提示
        QMessageBox.information(self, "已复制", "修复命令已复制到剪贴板，请粘贴到PyCharm终端执行。")

    def show_fix_command(self, cmd, name):
        """在下方文本框显示修复命令"""
        if cmd:
            self.cmd_text.setText(f"【{name}】修复命令：\n{cmd}")
        else:
            self.cmd_text.setText(f"【{name}】无需修复命令，请参考说明手动处理。")

    def clear_results(self):
        """清空之前的结果显示"""
        while self.result_layout.count():
            item = self.result_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        self.check_results.clear()
        self.cmd_text.clear()

    def run_checks(self):
        """执行所有检测项目，并更新界面"""
        self.clear_results()

        # ---------- 1. Python 版本检测 ----------
        py_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        if sys.version_info[:2] == (3, 11):
            self.add_result_item("Python 版本", 'pass', '', f"当前 {py_version}，符合要求 (3.11.x)")
        else:
            self.add_result_item("Python 版本", 'fail',
                                 "请安装 Python 3.11.9 并重新配置PyCharm解释器",
                                 f"当前 {py_version}，需要 3.11.x")

        # ---------- 2. 虚拟环境检测 ----------
        in_venv = hasattr(sys, 'real_prefix') or (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix)
        if in_venv:
            self.add_result_item("虚拟环境", 'pass', '', "已激活虚拟环境，依赖隔离正常")
        else:
            self.add_result_item("虚拟环境", 'fail',
                                 "请在PyCharm中为项目设置虚拟环境（File → Settings → Project → Python Interpreter → 新建Virtualenv）",
                                 "当前未使用虚拟环境，可能导致依赖冲突")

        # ---------- 3. 依赖库完整性检测 ----------
        for group, pkgs in REQUIRED_PACKAGES.items():
            for pkg in pkgs:
                # 处理特殊导入名称
                import_name = pkg
                pip_name = pkg
                for imp, pip in SPECIAL_IMPORTS.items():
                    if pkg == pip or pkg == imp:
                        import_name = imp
                        pip_name = pip
                        break
                try:
                    # 尝试导入
                    importlib.import_module(import_name)
                    self.add_result_item(f"依赖库 [{group}] {pkg}", 'pass', '', "已安装")
                except ImportError:
                    # 生成安装命令
                    install_cmd = f"pip install {pip_name} -i https://pypi.tuna.tsinghua.edu.cn/simple"
                    self.add_result_item(f"依赖库 [{group}] {pkg}", 'fail', install_cmd, f"缺失，请执行命令安装")

        # ---------- 4. 本地资源检测 ----------
        # 4.1 数据库文件
        db_path = os.path.join(os.path.dirname(__file__), REQUIRED_RESOURCES['database'])
        if os.path.exists(db_path):
            self.add_result_item("SQLite数据库文件", 'pass', '', f"已找到: {REQUIRED_RESOURCES['database']}")
        else:
            self.add_result_item("SQLite数据库文件", 'fail',
                                 "请在PyCharm中运行分段2的数据库初始化程序（后续步骤）",
                                 f"缺失 {REQUIRED_RESOURCES['database']}，需初始化")

        # 4.2 API密钥配置文件
        api_key_path = os.path.join(os.path.dirname(__file__), REQUIRED_RESOURCES['api_key_file'])
        if os.path.exists(api_key_path):
            self.add_result_item("API密钥配置", 'pass', '', "密钥文件已存在")
        else:
            self.add_result_item("API密钥配置", 'fail',
                                 "后续在系统配置界面配置即可，也可手动创建空文件",
                                 f"缺失 {REQUIRED_RESOURCES['api_key_file']}，暂不影响环境检测")

        # ---------- 5. 图表库兼容性检测 ----------
        try:
            import matplotlib
            import matplotlib.pyplot as plt
            plt.switch_backend('agg')  # 仅测试导入
            self.add_result_item("Matplotlib兼容性", 'pass', '', "可正常导入")
        except ImportError as e:
            self.add_result_item("Matplotlib兼容性", 'fail',
                                 "pip uninstall matplotlib -y && pip install matplotlib==3.7.1",
                                 f"导入失败: {str(e)[:50]}")

        try:
            import pyqtgraph
            self.add_result_item("PyQtGraph兼容性", 'pass', '', "可正常导入")
        except ImportError as e:
            self.add_result_item("PyQtGraph兼容性", 'fail',
                                 "pip install pyqtgraph==0.13.3",
                                 f"导入失败: {str(e)[:50]}")

        # ---------- 6. 硬件资源检测（16G内存要求）----------
        try:
            import psutil
            mem = psutil.virtual_memory()
            total_gb = mem.total / (1024 ** 3)
            if total_gb >= 16:
                self.add_result_item("硬件内存", 'pass', '', f"当前 {total_gb:.1f} GB，满足16G要求")
            else:
                self.add_result_item("硬件内存", 'warn', '', f"当前 {total_gb:.1f} GB，低于16G可能影响批量检测性能")
        except ImportError:
            # psutil未安装，跳过此项检测
            self.add_result_item("硬件内存", 'warn',
                                 "pip install psutil",
                                 "未安装psutil，跳过内存检测，建议安装后重新检测")

        # 检测完成，弹窗提示
        fail_count = sum(1 for item in self.check_results if item[1] == 'fail')
        if fail_count == 0:
            QMessageBox.information(self, "检测通过", "✅ 所有核心环境均已达标！可继续后续分段开发。")
        else:
            QMessageBox.warning(self, "检测未完全通过", f"❌ 仍有 {fail_count} 项未通过，请根据修复命令逐一解决。")


# ====================== 程序入口 ======================
def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    window = EnvCheckerWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
