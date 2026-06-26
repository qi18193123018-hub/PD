#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
特征库管理模
"""

import sys
import os
import sqlite3
import csv
import logging
from datetime import datetime
from qt_compat import Qt, QTimer

from qt_compat import QApplication, QAbstractItemView, QComboBox, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget
from qt_compat import QBrush, QColor, QFont

_logger = logging.getLogger(__name__)

# ====================== 数据库配======================
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


# ====================== 科技风深色样式表 ======================
DARK_STYLE = """
QMainWindow {
    background-color: #0a1928;
}
QWidget {
    background-color: #0a1928;
    color: #e0f2fe;
    font-family: Microsoft YaHei;
}
QGroupBox {
    border: 1px solid #2a4055;
    border-radius: 8px;
    margin-top: 10px;
    font-weight: bold;
    color: #b0e0ff;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 5px 0 5px;
}
QTableWidget {
    background-color: #1e2f3f;
    alternate-background-color: #253544;
    gridline-color: #2e6b8f;
    border: 1px solid #2a4055;
    border-radius: 5px;
    color: #e0f2fe;
}
QTableWidget::item {
    padding: 5px;
}
QTableWidget::item:selected {
    background-color: #0e5a8a;
}
QHeaderView::section {
    background-color: #0e4b6e;
    color: white;
    font-weight: bold;
    border: 1px solid #2a6f9c;
    padding: 5px;
}
QPushButton {
    background-color: #0e5a8a;
    color: white;
    border: none;
    border-radius: 5px;
    padding: 8px 16px;
    font-weight: bold;
    min-width: 80px;
}
QPushButton:hover {
    background-color: #1a7ab0;
}
QPushButton:pressed {
    background-color: #0c4e78;
}
QPushButton:disabled {
    background-color: #3a4a5a;
    color: #a0b0c0;
}
QLineEdit, QComboBox {
    background-color: #1e2f3f;
    border: 1px solid #2a6f9c;
    border-radius: 5px;
    padding: 6px;
    color: #e0f2fe;
}
QLineEdit:focus, QComboBox:focus {
    border: 2px solid #4a9fd8;
}
QLabel {
    color: #b0e0ff;
}
QComboBox QAbstractItemView {
    background-color: #1e2f3f;
    color: #e0f2fe;
    selection-background-color: #0e5a8a;
}
QScrollBar:vertical {
    background-color: #1e2f3f;
    width: 12px;
    border-radius: 6px;
}
QScrollBar::handle:vertical {
    background-color: #2a6f9c;
    border-radius: 6px;
}
QScrollBar::handle:vertical:hover {
    background-color: #3a8fc0;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    border: none;
    background: none;
}
"""


class FeatureManagerWindow(QMainWindow):
    """特征库管理主窗口"""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Phishing Feature Library")
        self.setGeometry(100, 100, 1200, 700)
        self.setStyleSheet(DARK_STYLE)

        # 中心控件
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setSpacing(15)
        main_layout.setContentsMargins(20, 20, 20, 20)

        # ========== 标题区域 ==========
        title_label = QLabel("📋 特征库管理面")
        title_label.setFont(QFont("Microsoft YaHei", 16, QFont.Bold))
        title_label.setAlignment(Qt.AlignCenter)
        main_layout.addWidget(title_label)

        # ========== 添加/编辑区域 ==========
        add_group = QGroupBox("添加/编辑特征")
        add_layout = QGridLayout(add_group)

        # 类型选择
        add_layout.addWidget(QLabel("特征类型:"), 0, 0)
        self.type_combo = QComboBox()
        self.type_combo.addItems(["keyword", "domain", "regex"])
        add_layout.addWidget(self.type_combo, 0, 1)

        # 特征
        add_layout.addWidget(QLabel("特征"), 0, 2)
        self.value_edit = QLineEdit()
        self.value_edit.setPlaceholderText("输入关键字、域名或正则表达式")
        add_layout.addWidget(self.value_edit, 0, 3)

        # 描述
        add_layout.addWidget(QLabel("描述:"), 1, 0)
        self.desc_edit = QLineEdit()
        self.desc_edit.setPlaceholderText("简短描")
        add_layout.addWidget(self.desc_edit, 1, 1, 1, 3)

        # 风险权重
        add_layout.addWidget(QLabel("风险权重:"), 2, 0)
        self.weight_edit = QLineEdit()
        self.weight_edit.setPlaceholderText("0.0 - 1.0，负值表示白名单")
        add_layout.addWidget(self.weight_edit, 2, 1)

        # 来源（默认用户添加）
        add_layout.addWidget(QLabel("来源:"), 2, 2)
        self.source_edit = QLineEdit()
        self.source_edit.setPlaceholderText("用户添加")
        self.source_edit.setText("用户添加")
        add_layout.addWidget(self.source_edit, 2, 3)

        # 按钮布局
        btn_layout = QHBoxLayout()
        self.add_btn = QPushButton("添加特征")
        self.add_btn.clicked.connect(self.add_feature)
        self.update_btn = QPushButton("✏️ 更新选中")
        self.update_btn.clicked.connect(self.update_feature)
        self.clear_btn = QPushButton("🔄 清空输入")
        self.clear_btn.clicked.connect(self.clear_inputs)

        btn_layout.addWidget(self.add_btn)
        btn_layout.addWidget(self.update_btn)
        btn_layout.addWidget(self.clear_btn)
        btn_layout.addStretch()
        add_layout.addLayout(btn_layout, 3, 0, 1, 4)

        main_layout.addWidget(add_group)

        # ========== 表格显示区域 ==========
        table_group = QGroupBox("📊 特征库列")
        table_layout = QVBoxLayout(table_group)

        self.table = QTableWidget()
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.DoubleClicked)  # 双击编辑
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)

        # 设置
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "ID", "类型", "特征", "描述", "权重", "来源", "添加时间"
        ])
        self.table.setColumnHidden(0, True)  # 隐藏ID

        table_layout.addWidget(self.table)
        main_layout.addWidget(table_group)

        # ========== 底部操作==========
        bottom_layout = QHBoxLayout()

        self.refresh_btn = QPushButton("🔄 刷新表格")
        self.refresh_btn.clicked.connect(self.load_data)
        bottom_layout.addWidget(self.refresh_btn)

        self.delete_btn = QPushButton("🗑删除选中")
        self.delete_btn.clicked.connect(self.delete_selected)
        bottom_layout.addWidget(self.delete_btn)

        self.backup_btn = QPushButton("💾 备份CSV")
        self.backup_btn.clicked.connect(self.backup_csv)
        bottom_layout.addWidget(self.backup_btn)

        self.import_btn = QPushButton("📂 导入CSV")
        self.import_btn.clicked.connect(self.import_csv)
        bottom_layout.addWidget(self.import_btn)

        bottom_layout.addStretch()

        # 状态标
        self.status_label = QLabel("就绪")
        self.status_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.status_label.setStyleSheet("color: #4caf50; font-size: 10pt;")
        bottom_layout.addWidget(self.status_label)

        main_layout.addLayout(bottom_layout)

        # 加载数据
        self.load_data()

    # ------------------ 数据库操------------------
    def get_connection(self):
        """获取数据库连"""
        return sqlite3.connect(DB_PATH)

    def load_data(self):
        """从数据库加载特征库数据到表格"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('''
                       SELECT id,
                              feature_type,
                              feature_value,
                              description,
                              risk_weight,
                              source,
                              added_time
                       FROM feature_library
                       ORDER BY added_time DESC
                       ''')
        rows = cursor.fetchall()
        conn.close()

        self.table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, value in enumerate(row):
                item = QTableWidgetItem(str(value))
                # 根据权重着
                if j == 4:  # 权重
                    weight = float(value)
                    if weight > 0.7:
                        item.setForeground(QBrush(QColor(255, 100, 100)))  # 
                    elif weight > 0.4:
                        item.setForeground(QBrush(QColor(255, 200, 100)))  # 
                    elif weight < 0:
                        item.setForeground(QBrush(QColor(100, 255, 100)))  # 绿（白名单）
                item.setFlags(
                    item.flags() | Qt.ItemIsEditable if j != 0 and j != 6 else item.flags() & ~Qt.ItemIsEditable)
                self.table.setItem(i, j, item)

        self.table.resizeColumnsToContents()
        self.status_label.setText(f"已加载 {len(rows)} 条特征记录")

    # ------------------ 增删------------------
    def add_feature(self):
        """添加新特"""
        feature_type = self.type_combo.currentText()
        feature_value = self.value_edit.text().strip()
        description = self.desc_edit.text().strip()
        weight_text = self.weight_edit.text().strip()
        source = self.source_edit.text().strip()

        # 输入验证
        if not feature_value:
            QMessageBox.warning(self, "输入错误", "特征值不能为空！")
            return

        try:
            weight = float(weight_text) if weight_text else 1.0
        except ValueError:
            QMessageBox.warning(self, "输入错误", "风险权重必须是数字！")
            return

        if not source:
            source = "用户添加"

        conn = self.get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                           INSERT INTO feature_library
                               (feature_type, feature_value, description, risk_weight, source)
                           VALUES (?, ?, ?, ?, ?)
                           ''', (feature_type, feature_value, description, weight, source))
            conn.commit()
            QMessageBox.information(self, "成功", "特征添加成功")
            self.clear_inputs()
            self.load_data()
        except sqlite3.IntegrityError:
            QMessageBox.warning(self, "添加失败", "该特征值已存在，请勿重复添加")
        except (sqlite3.Error, OSError) as e:
            QMessageBox.critical(self, "数据库错", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def update_feature(self):
        """更新选中的特"""
        current_row = self.table.currentRow()
        if current_row < 0:
            QMessageBox.warning(self, "未选中", "请先选中要更新的行！")
            return

        # 获取当前行各列数
        feature_id = self.table.item(current_row, 0).text()
        feature_type = self.table.item(current_row, 1).text()
        feature_value = self.table.item(current_row, 2).text()
        description = self.table.item(current_row, 3).text()
        weight = self.table.item(current_row, 4).text()
        source = self.table.item(current_row, 5).text()

        # 更新到数据库
        conn = self.get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
                           UPDATE feature_library
                           SET feature_type=?,
                               feature_value=?,
                               description=?,
                               risk_weight=?,
                               source=?
                           WHERE id = ?
                           ''', (feature_type, feature_value, description, weight, source, feature_id))
            conn.commit()
            QMessageBox.information(self, "成功", "特征更新成功")
            self.load_data()
        except Exception as e:
            QMessageBox.critical(self, "更新失败", f"更新失败：{str(e)}")
        finally:
            conn.close()

    def delete_selected(self):
        """删除选中的行"""
        selected_rows = set()
        for item in self.table.selectedItems():
            selected_rows.add(item.row())

        if not selected_rows:
            QMessageBox.warning(self, "未选中", "请先选中要删除的行！")
            return

        reply = QMessageBox.question(self, "确认删除",
                                     f"确定要删除选中 {len(selected_rows)} 条特征吗？",
                                     QMessageBox.Yes | QMessageBox.No)
        if reply != QMessageBox.Yes:
            return

        conn = self.get_connection()
        cursor = conn.cursor()
        success = 0
        for row in selected_rows:
            feature_id = self.table.item(row, 0).text()
            try:
                cursor.execute("DELETE FROM feature_library WHERE id=?", (feature_id,))
                success += 1
            except (sqlite3.Error, OSError) as e:
                print(f"删除ID {feature_id} 失败：{e}")
        conn.commit()
        conn.close()

        QMessageBox.information(self, "删除完成", f"成功删除 {success} 条记录")
        self.load_data()

    # ------------------ 工具函数 ------------------
    def clear_inputs(self):
        """清空输入"""
        self.value_edit.clear()
        self.desc_edit.clear()
        self.weight_edit.clear()
        self.source_edit.setText("用户添加")
        self.type_combo.setCurrentIndex(0)

    def backup_csv(self):
        """备份特征库为CSV文件"""
        # 确保backups目录存在
        backup_dir = os.path.join(os.path.dirname(__file__), 'backups')
        os.makedirs(backup_dir, exist_ok=True)

        # 生成文件名（含时间戳
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"feature_backup_{timestamp}.csv"
        file_path, _ = QFileDialog.getSaveFileName(
            self, "保存备份", os.path.join(backup_dir, default_name),
            "CSV文件 (*.csv);;所有文(*)"
        )

        if not file_path:
            return

        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM feature_library")
        rows = cursor.fetchall()
        col_names = [description[0] for description in cursor.description]
        conn.close()

        try:
            with open(file_path, 'w', newline='', encoding='utf-8-sig') as f:
                writer = csv.writer(f)
                writer.writerow(col_names)
                writer.writerows(rows)
            QMessageBox.information(self, "备份成功", f"已保{len(rows)} 条特征到：\n{file_path}")
        except (OSError, IOError, PermissionError) as e:
            QMessageBox.critical(self, "备份失败", f"保存文件失败：{str(e)}")

    def import_csv(self):
        """从CSV文件导入特征（自动去重）"""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "选择要导入的CSV文件",
            os.path.join(os.path.dirname(__file__), 'backups'),
            "CSV文件 (*.csv);;所有文(*)"
        )

        if not file_path:
            return

        try:
            with open(file_path, 'r', encoding='utf-8-sig') as f:
                reader = csv.reader(f)
                headers = next(reader)  # 跳过表头
                rows = list(reader)
        except (OSError, IOError, PermissionError) as e:
            QMessageBox.critical(self, "读取失败", f"无法读取CSV文件：{str(e)}")
            return

        # 确认导入
        reply = QMessageBox.question(
            self, "确认导入",
            f"将从文件导入 {len(rows)} 条记录（重复特征值将被忽略）。\n继续吗？",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return

        conn = self.get_connection()
        cursor = conn.cursor()
        success = 0
        for row in rows:
            # 假设CSV列顺序与数据库一致：id, type, value, desc, weight, source, added_time
            # 我们忽略id和added_time，使用当前时
            if len(row) >= 6:
                feature_type = row[1]
                feature_value = row[2]
                description = row[3]
                try:
                    weight = float(row[4])
                except (ValueError, TypeError) as exc:
                    _logger.warning(
                        "CSV 权重解析失败，已回退1.0",
                        extra={"row": row, "error": str(exc)},
                    )
                    weight = 1.0
                source = row[5] if len(row) > 5 else "CSV导入"


                try:
                    cursor.execute('''
                                   INSERT
                                   OR IGNORE INTO feature_library 
                        (feature_type, feature_value, description, risk_weight, source, added_time)
                        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                                   ''', (feature_type, feature_value, description, weight, source))
                    if cursor.rowcount > 0:
                        success += 1
                except (sqlite3.Error, OSError) as e:
                    print(f"导入失败: {e}")
        conn.commit()
        conn.close()

        QMessageBox.information(self, "导入完成",
                                f"成功导入 {success} 条新特征，已忽略 {len(rows) - success} 条重复记录")
        self.load_data()


def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    window = FeatureManagerWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
