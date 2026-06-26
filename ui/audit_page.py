import os
from datetime import datetime

from qt_compat import Qt
from qt_compat import QColor, QBrush
from qt_compat import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListView,
    QComboBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from auth_utils import AUDIT_ACTION_LABELS, export_scoped_audit_logs, fetch_audit_logs
from theme import apply_glass_shadow, normalize_stylesheet, polish_combo_popup_view, theme_palette
from visual_effects import HoverLiftButton, polish_glass_page


class AuditPage(QWidget):
    def __init__(self, username, role, parent=None):
        super().__init__(parent)
        self.username = username
        self.role = role
        self._rows = []
        self._build_ui()
        polish_glass_page(self)
        self.refresh_theme_styles()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        summary = QLabel(self._scope_summary_text())
        summary.setWordWrap(True)
        summary.setStyleSheet(
            'background:rgba(6,24,46,0.88);border:1px solid rgba(90,208,255,0.24);'
            'border-radius:16px;color:#dff4ff;font-size:13px;font-weight:700;padding:12px 14px;'
        )
        layout.addWidget(summary)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        filter_row.addWidget(self._label('操作类型'))
        self.action_combo = self._combo()
        self.action_combo.addItem('全部操作', 'all')
        for action, label in AUDIT_ACTION_LABELS.items():
            self.action_combo.addItem(label, action)
        self.action_combo.currentIndexChanged.connect(self.load_audit_logs)
        filter_row.addWidget(self.action_combo)

        filter_row.addWidget(self._label('执行结果'))
        self.success_combo = self._combo(min_width=120)
        self.success_combo.addItem('全部结果', 'all')
        self.success_combo.addItem('仅成功', 'success')
        self.success_combo.addItem('仅失败', 'failed')
        self.success_combo.currentIndexChanged.connect(self.load_audit_logs)
        filter_row.addWidget(self.success_combo)

        filter_row.addWidget(self._label('搜索'))
        self.keyword_edit = QLineEdit()
        self.keyword_edit.setPlaceholderText('按用户名、操作类型或详情搜索')
        self.keyword_edit.returnPressed.connect(self.load_audit_logs)
        self.keyword_edit.setStyleSheet(
            'QLineEdit{background:rgba(9,22,40,0.92);color:#eef8ff;border:1px solid rgba(40,201,255,0.36);'
            'border-radius:14px;padding:8px 12px;font-size:13px;font-weight:700;}'
            'QLineEdit:focus{border:1px solid #28c9ff;background:rgba(6,18,34,0.96);}'
        )
        filter_row.addWidget(self.keyword_edit, 1)

        self.refresh_btn = HoverLiftButton('刷新日志')
        self.refresh_btn.clicked.connect(self.load_audit_logs)
        filter_row.addWidget(self.refresh_btn)

        self.export_btn = HoverLiftButton('导出审计日志')
        self.export_btn.clicked.connect(self.export_logs)
        filter_row.addWidget(self.export_btn)
        layout.addLayout(filter_row)

        self.summary_label = QLabel('正在读取审计日志...')
        self.summary_label.setWordWrap(True)
        self.summary_label.setStyleSheet('color:#9fd7ff;font-size:12px;')
        layout.addWidget(self.summary_label)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(['时间', '操作人', '角色', '操作类型', '结果', '详情'])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setStyleSheet(
            'QTableWidget{background:rgba(5,18,35,0.96);color:#eaf6ff;border:none;border-radius:16px;'
            'selection-background-color:rgba(38,123,255,0.28);selection-color:#ffffff;'
            'alternate-background-color:rgba(9,29,54,0.92);font-size:13px;}'
            'QHeaderView::section{background:rgba(16,45,78,0.96);color:#9fdcff;border:none;'
            'padding:10px 8px;font-size:13px;font-weight:800;}'
            'QTableCornerButton::section{background:rgba(16,45,78,0.96);border:none;}'
        )
        layout.addWidget(self.table, 1)
        apply_glass_shadow(self.table, blur_radius=18, alpha=28, y_offset=4)

    def _scope_summary_text(self):
        if self.role == 'super_admin':
            return '这里会显示全系统的关键后台操作，包含登录、注册、用户管理、训练与数据准备。'
        return '这里仅显示你自己的操作，以及普通用户相关的关键后台操作，方便日常运营排查。'

    def _label(self, text):
        label = QLabel(text)
        label.setStyleSheet('color:#8ab8dc;font-size:12px;font-weight:700;')
        return label

    def _combo(self, min_width=160):
        combo = QComboBox()
        combo.setMinimumWidth(min_width)
        combo.setMinimumHeight(40)
        combo.setView(QListView(combo))
        palette = theme_palette()
        accent = palette.get('accent', '#28c9ff')
        input_bg = palette.get('input_bg', 'rgba(9,22,40,0.92)')
        panel_bg = palette.get('panel_bg', 'rgba(7,18,32,0.96)')
        text_main = palette.get('text_main', '#eef8ff')
        combo.setStyleSheet(
            normalize_stylesheet(
                f"QComboBox{{background-color:{input_bg};color:{text_main};border:1px solid {accent};"
                "border-radius:14px;padding:8px 14px 8px 12px;font-size:13px;font-weight:700;}"
                f"QComboBox:hover{{background-color:{panel_bg};}}"
                f"QComboBox:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
                "QComboBox::drop-down{border:none;background:transparent;width:24px;}"
            )
        )
        polish_combo_popup_view(
            combo,
            combo.view(),
            background=panel_bg,
            border=accent,
            text=text_main,
            hover_background=panel_bg,
            selected_background=accent,
            radius=14,
            min_width=max(180, min_width),
        )
        return combo

    def warm_up(self):
        self.load_audit_logs()

    def refresh_language(self):
        self.load_audit_logs()

    def refresh_theme_styles(self):
        tokens = theme_palette()
        accent = tokens.get('accent', '#28c9ff')
        panel_bg = tokens.get('panel_bg', 'rgba(5,18,35,0.96)')
        input_bg = tokens.get('input_bg', 'rgba(9,22,40,0.92)')
        surface = tokens.get('surface', 'rgba(9,29,54,0.92)')
        text_main = tokens.get('text_main', '#eaf6ff')
        text_muted = tokens.get('text_muted', '#8ab8dc')
        self.setStyleSheet(f'background:transparent;color:{text_main};')
        for label in self.findChildren(QLabel):
            if label is self.summary_label:
                continue
            label.setStyleSheet(f'color:{text_muted};font-size:12px;font-weight:700;')
        if hasattr(self, 'summary_label'):
            self.summary_label.setStyleSheet(f'color:{text_muted};font-size:12px;background:transparent;')
        if hasattr(self, 'keyword_edit'):
            self.keyword_edit.setStyleSheet(
                f'QLineEdit{{background:{input_bg};color:{text_main};border:1px solid rgba(40,201,255,0.36);'
                'border-radius:14px;padding:8px 12px;font-size:13px;font-weight:700;}}'
                f'QLineEdit:focus{{border:1px solid {accent};background:{panel_bg};}}'
            )
        for combo in (getattr(self, 'action_combo', None), getattr(self, 'success_combo', None)):
            if combo is None:
                continue
            combo.setStyleSheet(
                normalize_stylesheet(
                    f"QComboBox{{background-color:{input_bg};color:{text_main};border:1px solid {accent};"
                    "border-radius:14px;padding:8px 14px 8px 12px;font-size:13px;font-weight:700;}}"
                    f"QComboBox:hover{{background-color:{panel_bg};}}"
                    f"QComboBox:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
                    "QComboBox::drop-down{border:none;background:transparent;width:24px;}"
                )
            )
            polish_combo_popup_view(
                combo,
                combo.view(),
                background=panel_bg,
                border=accent,
                text=text_main,
                hover_background=surface,
                selected_background=accent,
                radius=14,
                min_width=max(180, combo.minimumWidth()),
            )
        if hasattr(self, 'table'):
            self.table.setStyleSheet(
                f'QTableWidget{{background:{panel_bg};color:{text_main};border:none;border-radius:16px;'
                'selection-background-color:rgba(38,123,255,0.28);selection-color:#ffffff;'
                f'alternate-background-color:{surface};font-size:13px;}}'
                f'QHeaderView::section{{background:{surface};color:{accent};border:none;'
                'padding:10px 8px;font-size:13px;font-weight:800;}}'
                f'QTableCornerButton::section{{background:{surface};border:none;}}'
            )

    def load_audit_logs(self):
        self._rows = fetch_audit_logs(
            self.role,
            self.username,
            action_filter=self.action_combo.currentData() if hasattr(self, 'action_combo') else 'all',
            success_filter=self.success_combo.currentData() if hasattr(self, 'success_combo') else 'all',
            keyword=self.keyword_edit.text().strip() if hasattr(self, 'keyword_edit') else '',
            limit=400,
        )
        self.table.setRowCount(len(self._rows))
        success_count = 0
        failed_count = 0
        for row, item in enumerate(self._rows):
            outcome_text = '成功' if item.get('success') else '失败'
            if item.get('success'):
                success_count += 1
            else:
                failed_count += 1
            values = [
                str(item.get('created_at') or '-'),
                str(item.get('username') or '-'),
                self._role_label(item.get('actor_role')),
                str(item.get('action_label') or '-'),
                outcome_text,
                str(item.get('detail') or '-'),
            ]
            for col, value in enumerate(values):
                table_item = QTableWidgetItem(value)
                table_item.setToolTip(value)
                if col == 4:
                    table_item.setForeground(QBrush(QColor('#73ffc8' if item.get('success') else '#ff8a80')))
                self.table.setItem(row, col, table_item)
        self.summary_label.setText(
            f'当前共显示 {len(self._rows)} 条日志，其中成功 {success_count} 条，失败 {failed_count} 条。'
        )

    def export_logs(self):
        report_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache', 'reports')
        os.makedirs(report_dir, exist_ok=True)
        default_name = f'audit-log-{self.username}-{datetime.now().strftime("%Y%m%d-%H%M%S")}.txt'
        path, _ = QFileDialog.getSaveFileName(
            self,
            '导出操作审计日志',
            os.path.join(report_dir, default_name),
            '文本文件 (*.txt)',
        )
        if not path:
            return
        count = export_scoped_audit_logs(
            path,
            self.role,
            self.username,
            action_filter=self.action_combo.currentData(),
            success_filter=self.success_combo.currentData(),
            keyword=self.keyword_edit.text().strip(),
            limit=5000,
        )
        from qt_compat import QMessageBox

        QMessageBox.information(self, '导出完成', f'已导出 {count} 条审计日志。\n{path}')

    @staticmethod
    def _role_label(value):
        mapping = {
            'user': '普通用户',
            'admin': '管理员',
            'super_admin': '超级管理员',
            '': '未知',
        }
        return mapping.get(str(value or '').strip(), str(value or '未知'))
