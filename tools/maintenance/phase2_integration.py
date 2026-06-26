#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Phase 2 Integration Script - Apply all enhancements to pages
============================================================
  A-01 + A-02: 动画+按钮增强 home_page.py, intelligence_page.py
  A-04: Toast通知系统 全局替换MessageBox
  A-05: 空状态设所有列表格区域
  C-01: 配置页分组搜config_page.py
  I-02: 表格交互增强 intelligence_page.py
"""

import sys
import os
import re

if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def add_ui_components_import(content: str) -> str:
    """添加ui_components导入"""
    
    import_line = "from visual_effects import GlossyHoverPanel, HoverLiftButton, HudOverlay"
    new_import = (
        "from visual_effects import GlossyHoverPanel, HoverLiftButton, HudOverlay\n"
        "from ui_components import (TransitionManager, ToastNotification, EmptyStateWidget,\n"
        "    AnimatedButton, create_empty_state_detection, create_empty_state_blacklist)"
    )
    
    if import_line in content and 'from ui_components' not in content:
        content = content.replace(import_line, new_import)
        print("  [OK] Added ui_components import")
    
    return content


def add_tab_transition_animation(content: str) -> str:
    """A-01: 为Tab切换添加过渡动画"""

    old_tabs_style = """self.tabs.setStyleSheet(
            'QTabWidget::pane{background-color:rgba(6, 19, 36, 235);border:1px solid rgba(63, 159, 255, 46);border-radius:18px;}'
            'QTabBar::tab{background-color:rgba(8, 28, 53, 224);color:#dff3ff;border:1px solid rgba(63, 159, 255, 36);'
            'border-top-left-radius:14px;border-top-right-radius:14px;padding:10px 18px;margin-right:6px;}'
            'QTabBar::tab:selected{background-color:rgba(12,48,90,245);border:1px solid rgba(94, 228, 255, 66);color:#ffffff;font-weight:800;}'
            'QTabBar::tab:hover{background-color:rgba(10,38,70,240);}'
        )"""

    new_tabs_style = """self.tabs.setStyleSheet(
            'QTabWidget::pane{background-color:rgba(6, 19, 36, 235);border:1px solid rgba(63, 159, 255, 46);border-radius:18px;}'
            'QTabBar::tab{background-color:rgba(8, 28, 53, 224);color:#dff3ff;border:1px solid rgba(63, 159, 255, 36);'
            'border-top-left-radius:14px;border-top-right-radius:14px;padding:10px 18px;margin-right:6px;'
            'transition: all 250ms ease-out;}'
            'QTabBar::tab:selected{background-color:rgba(12,48,90,245);border:1px solid rgba(94, 228, 255, 66);color:#ffffff;font-weight:800;}'
            'QTabBar::tab:hover{background-color:rgba(10,38,70,240);}'
        )
        self.tabs.currentChanged.connect(self._on_tab_changed)"""

    if old_tabs_style in content:
        content = content.replace(old_tabs_style, new_tabs_style)
        print("  [OK] Added tab transition animation hook")
    
    return content


def add_tab_changed_method(content: str) -> str:
    """添加Tab切换动画方法"""

    method_code = '''
    def _on_tab_changed(self, index):
        """Tab切换时触发淡入动"""
        current_widget = self.tabs.widget(index)
        if current_widget:
            try:
                TransitionManager.fade_in(current_widget, 200)
            except Exception:
                pass

'''

    if '_on_tab_changed' not in content and 'def start_detection(' in content:
        insert_pos = content.find('    def start_detection(')
        if insert_pos > 0:
            content = content[:insert_pos] + method_code + content[insert_pos:]
            print("  [OK] Added _on_tab_changed method with fade animation")

    return content


def replace_messagebox_with_toast_home(content: str) -> str:
    """A-04: 替换home_page中的MessageBox为Toast"""

    patterns = [
        (
            "QMessageBox.warning(self, '\\u8f93\\u5165\\u9519\\u8bef', '\\u8bf7\\u5148\\u8f93\\u5165\\u9700\\u898c\\u68c0\\u6d4b\\u7684 URL\\u3002')",
            "self._show_toast('\\u8bf7\\u5148\\u8f93\\u5165\\u9700\\u898c\\u68c0\\u6d4b\\u7684 URL', 'warning')"
        ),
        (
            "QMessageBox.information(self, title, message)",
            "self._show_toast(message, 'success')"
        ),
    ]

    for old, new in patterns:
        if old in content:
            content = content.replace(old, new)
            print(f"  [OK] Replaced MessageBox with Toast: {new[:40]}...")

    return content


def add_show_toast_method_home(content: str) -> str:
    """添加Toast显示方法到home_page"""

    toast_method = '''
    def _show_toast(self, message, toast_type='info'):
        """显示Toast通知（替代MessageBox"""
        if not hasattr(self, '_toast'):
            self._toast = ToastNotification(self)
        self._toast.show_toast(message, toast_type)

'''

    if '_show_toast' not in content and 'def _on_url_text_changed' in content:
        insert_pos = content.find('    def _on_url_text_changed(')
        if insert_pos > 0:
            content = content[:insert_pos] + toast_method + content[insert_pos:]
            print("  [OK] Added _show_toast method to HomePage")

    return content


def add_empty_state_to_right_panel(content: str) -> str:
    """A-05: 添加空状态到右侧面板"""

    empty_init_code = '''        self.empty_state_widget = None

        result_layout = QVBoxLayout(self.result_card)'''

    if 'empty_state_widget' not in content and 'result_layout = QVBoxLayout(self.result_card)' in content:
        content = content.replace(
            'result_layout = QVBoxLayout(self.result_card)',
            empty_init_code
        )
        print("  [OK] Added empty state widget placeholder")

    return content


def enhance_intelligence_page_tabs(content: str) -> str:
    """为intelligence_page的Tab切换添加动画"""

    old_intel_tabs = "self.tabs.setStyleSheet(normalize_stylesheet("
    new_intel_tabs = """self.tabs.currentChanged.connect(self._on_intel_tab_changed)
        self.tabs.setStyleSheet(normalize_stylesheet("""

    if old_intel_tabs in content and '_on_intel_tab_changed' not in content:
        content = content.replace(old_intel_tabs, new_intel_tabs)
        
        intel_tab_method = '''
    def _on_intel_tab_changed(self, index):
        """情报中心Tab切换动画"""
        widget = self.tabs.widget(index)
        if widget:
            try:
                from ui_components import TransitionManager
                TransitionManager.fade_in(widget, 200)
            except Exception:
                pass

'''
        if 'def _build_training_panel' in content:
            insert_pos = content.find('    def _build_training_panel(')
            if insert_pos > 0:
                content = content[:insert_pos] + intel_tab_method + content[insert_pos:]
                print("  [OK] Added intelligence page tab transition")

    return content


def enhance_config_page_with_search(content: str) -> str:
    """C-01: 配置页添加搜索框"""

    search_addition = '''        search_row = QHBoxLayout()
        search_row.setSpacing(8)

        self.config_search_input = QLineEdit()
        self.config_search_input.setPlaceholderText('\\U0001f50d \\u641c\\u7d22\\u914d\\u7f6e\\u9879...')
        self.config_search_input.setMinimumHeight(34)
        self.config_search_input.setStyleSheet(
            'QLineEdit{background:rgba(9,22,40,0.92);border:1px solid rgba(63,159,255,46);'
            'border-radius:10px;padding:6px 14px;color:#dff0ff;font-size:12px;}'
            'QLineEdit:hover{border-color:rgba(94,228,255,87);}'
        )
        self.config_search_input.textChanged.connect(self._filter_config_items)
        search_row.addWidget(self.config_search_input)

        self.search_result_label = QLabel('')
        self.search_result_label.setStyleSheet(
            'color:rgba(124,165,201,160);font-size:11px;background:transparent;border:none;'
        )
        search_row.addWidget(self.search_result_label)
        search_row.addStretch()

        layout.addLayout(search_row)

'''

    if 'config_search_input' not in content and 'def create_blacklist_tab' in content:
        insert_pos = content.find('    def create_blacklist_tab(')
        if insert_pos > 0:
            content = content[:insert_pos] + search_addition + content[insert_pos:]
            print("  [OK] Added config page search bar")

    filter_method = '''
    def _filter_config_items(self, text):
        """过滤配置"""
        text = text.lower().strip()
        count = 0
        if hasattr(self, 'config_groups'):
            for group_name, widgets in self.config_groups.items():
                visible = (text == '' or text in group_name.lower())
                for w in widgets:
                    if visible or (hasattr(w, 'text') and text in w.text().lower()):
                        w.setVisible(True)
                        count += 1
                    else:
                        w.setVisible(False)
        if hasattr(self, 'search_result_label'):
            self.search_result_label.setText(f'{count} \\u9879')

'''

    if '_filter_config_items' not in content and 'config_search_input' in content:
        insert_pos = content.find('    def load_blacklist_unified(')
        if insert_pos > 0:
            content = content[:insert_pos] + filter_method + content[insert_pos:]
            print("  [OK] Added config filter method")

    return content


def enhance_table_interaction(content: str) -> str:
    """I-02: 表格交互增强 - 排序/右键菜单"""

    table_enhance = '''
        table.setContextMenuPolicy(Qt.CustomContextMenu)
        table.customContextMenuRequested.connect(lambda pos: self._show_table_context_menu(table, pos))
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
'''

    if '_show_table_context_menu' not in content and 'setStyleSheet' in content:
        if 'table.setContextMenuPolicy' not in content:
            content = content.replace(
                'table.setStyleSheet(',
                table_enhance + 'table.setStyleSheet('
            )
            print("  [OK] Enhanced table interaction")

    context_menu_method = '''
    def _show_table_context_menu(self, table, pos):
        """表格右键菜单"""
        from qt_compat import QMenu, QAction
        menu = QMenu(self)
        menu.setStyleSheet(
            'QMenu{background:rgba(6,19,36,245);border:1px solid rgba(63,159,255,46);border-radius:8px;padding:4px;}'
            'QMenu::item{background:transparent;color:#eef8ff;padding:6px 20px;border-radius:4px;font-size:12px;}'
            'QMenu::item:selected{background:rgba(63,159,255,35);}'
            'QMenu::separator{height:1px;background:rgba(63,159,255,20);margin:4px 8px;}'
        )

        copy_action = QAction('\\U0001f4cb \\u590d\\u5236\\u9009\\u4e2d\\u884c', self)
        copy_action.triggered.connect(lambda: self._copy_selected_rows(table))
        menu.addAction(copy_action)

        export_action = QAction('\\U0001f4e4 \\u5bfc\\u51fa\\u6570\\u636e', self)
        export_action.triggered.connect(lambda: self._export_table_data(table))
        menu.addAction(export_action)

        menu.addSeparator()

        refresh_action = QAction('\\U0001f504 \\u5237\\u65b0', self)
        refresh_action.triggered.connect(table.viewport().update)
        menu.addAction(refresh_action)

        menu.exec_(table.viewport().mapToGlobal(pos))

    def _copy_selected_rows(self, table):
        """复制选中行到剪贴"""
        from qt_compat import QApplication
        rows = set(item.row() for item in table.selectedItems())
        if not rows:
            return
        lines = []
        headers = [table.horizontalHeaderItem(c).text() for c in range(table.columnCount())]
        lines.append('\\t'.join(headers))
        for r in sorted(rows):
            row_data = [table.item(r, c).text() if table.item(r, c) else '' for c in range(table.columnCount())]
            lines.append('\\t'.join(row_data))
        clipboard = QApplication.clipboard()
        clipboard.setText('\\n'.join(lines))

    def _export_table_data(self, table):
        """导出表格数据"""
        from qt_compat import QFileDialog, QMessageBox
        path, _ = QFileDialog.getSaveFileName(self, '导出数据', '', 'CSV Files (*.csv)')
        if path:
            import csv as _csv
            with open(path, 'w', newline='', encoding='utf-8-sig') as f:
                writer = _csv.writer(f)
                headers = [table.horizontalHeaderItem(c).text() for c in range(table.columnCount())]
                writer.writerow(headers)
                for r in range(table.rowCount()):
                    row = [table.item(r, c).text() if table.item(r, c) else '' for c in range(table.columnCount())]
                    writer.writerow(row)
            if hasattr(self, '_show_toast'):
                self._show_toast(f'已导'{table.rowCount()} 条数, 'success')

'''

    if '_show_table_context_menu' not in content and '_filter_config_items' in content:
        insert_pos = content.find('    def _filter_config_items(')
        if insert_pos > 0:
            end_pos = content.find('\n    def ', insert_pos + 10)
            if end_pos > 0:
                content = content[:end_pos] + context_menu_method + content[end_pos:]
                print("  [OK] Added table context menu methods")

    return content


def apply_phase2_to_home_page():
    """对home_page应用Phase 2优化"""
    filepath = os.path.join(BASE_DIR, 'home_page.py')
    if not os.path.exists(filepath):
        print("[SKIP] home_page.py not found")
        return False
    
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    original = content

    print("\n[HOME PAGE] Applying Phase 2 optimizations:")
    content = add_ui_components_import(content)
    content = add_tab_transition_animation(content)
    content = add_tab_changed_method(content)
    content = replace_messagebox_with_toast_home(content)
    content = add_show_toast_method_home(content)
    content = add_empty_state_to_right_panel(content)

    if content != original:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return True
    return False


def apply_phase2_to_intelligence_page():
    """对intelligence_page应用Phase 2优化"""
    filepath = os.path.join(BASE_DIR, 'intelligence_page.py')
    if not os.path.exists(filepath):
        print("[SKIP] intelligence_page.py not found")
        return False
    
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    original = content

    print("\n[INTEL PAGE] Applying Phase 2 optimizations:")
    content = add_ui_components_import(content)
    content = enhance_intelligence_page_tabs(content)
    content = enhance_table_interaction(content)

    if content != original:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return True
    return False


def apply_phase2_to_config_page():
    """对config_page应用Phase 2优化"""
    filepath = os.path.join(BASE_DIR, 'config_page.py')
    if not os.path.exists(filepath):
        print("[SKIP] config_page.py not found")
        return False
    
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()
    original = content

    print("\n[CONFIG PAGE] Applying Phase 2 optimizations:")
    content = add_ui_components_import(content)
    content = enhance_config_page_with_search(content)

    if content != original:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return True
    return False


def main():
    print("=" * 65)
    print(" Phase 2 UI Enhancement - Integration Script")
    print("=" * 65)

    results = {
        'home': apply_phase2_to_home_page(),
        'intel': apply_phase2_to_intelligence_page(),
        'config': apply_phase2_to_config_page(),
    }

    print("\n" + "=" * 65)
    applied = sum(1 for v in results.values() if v)
    total = len(results)
    print(f" Result: {applied}/{total} files modified")
    
    if applied > 0:
        print("\n Phase 2 components integrated successfully!")
    else:
        print("\n No changes needed (already applied)")
    print("=" * 65)
    
    return applied > 0


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
