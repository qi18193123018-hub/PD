#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
反馈系统模块

功能
1. 用户提交反馈（风险URL、白名单、品牌特征库、关系图谱）
2. 管理超级管理员审核反
3. 审核通过后自动存入对应数据库
4. 提供完整的反馈生命周期管
"""

import os
import sqlite3
import json
from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import Enum

from qt_compat import (
    Qt,
    pyqtSignal,
    QApplication,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QTableWidgetItem,
    QTableWidget,
    QHeaderView,
    QInputDialog,
)
from qt_compat import QColor, QFont, QLinearGradient, QPainter, QPen
from qt_compat import QAbstractItemView
from theme import theme_palette
from visual_effects import HoverLiftButton, polish_dialog_window


DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class FeedbackType(Enum):
    """反馈类型枚举"""
    RISK_URL = 'risk_url'           # 风险URL
    WHITELIST = 'whitelist'         # 白名单申请
    BRAND_FEATURE = 'brand_feature' # 品牌特征
    GRAPH_RELATION = 'graph_relation' # 关系图谱


class FeedbackStatus(Enum):
    """反馈状态枚举"""
    PENDING = 'pending'             # 待审
    APPROVED = 'approved'           # 已通过
    REJECTED = 'rejected'           # 已拒绝
    PROCESSING = 'processing'       # 处理中


class FeedbackManager:
    """反馈管理器 - 单例模式"""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        self._ensure_table()

    def _get_connection(self) -> sqlite3.Connection:
        """获取数据库连接"""
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_table(self):
        """确保反馈表存在"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_feedback
            (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                feedback_type TEXT NOT NULL,
                content TEXT NOT NULL,
                description TEXT,
                evidence TEXT,
                submitter TEXT NOT NULL,
                submit_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT DEFAULT 'pending',
                reviewer TEXT,
                review_time TIMESTAMP,
                review_comment TEXT,
                priority INTEGER DEFAULT 0,
                extra_data TEXT
            )
        ''')
        
        # 创建索引
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_feedback_type ON user_feedback(feedback_type)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_feedback_status ON user_feedback(status)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_feedback_submitter ON user_feedback(submitter)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_feedback_submit_time ON user_feedback(submit_time DESC)')
        
        conn.commit()
        conn.close()
    
    def submit_feedback(self, feedback_type: str, content: str, description: str = '',
                       evidence: str = '', submitter: str = 'anonymous', 
                       extra_data: Dict = None) -> int:
        """
        提交反馈
        
        Args:
            feedback_type: 反馈类型 (risk_url/whitelist/brand_feature/graph_relation)
            content: 反馈内容（URL或域名等
            description: 详细描述
            evidence: 证据信息（JSON格式
            submitter: 提交者用户名
            extra_data: 额外数据（JSON格式
            
        Returns:
            新反馈的ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        extra_json = json.dumps(extra_data, ensure_ascii=False) if extra_data else None
        
        cursor.execute('''
            INSERT INTO user_feedback 
            (feedback_type, content, description, evidence, submitter, submit_time, extra_data)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (feedback_type, content, description, evidence, submitter, now, extra_json))
        
        feedback_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return feedback_id
    
    def get_pending_feedback(self, limit: int = 50) -> List[Dict]:
        """获取待审核的反馈列表"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM user_feedback 
            WHERE status = 'pending' OR status = 'processing'
            ORDER BY priority DESC, submit_time ASC
            LIMIT ?
        ''', (limit,))
        
        rows = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return rows
    
    def get_all_feedback(self, status_filter: str = None, 
                        type_filter: str = None, limit: int = 100) -> List[Dict]:
        """获取所有反馈（支持筛选）"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        query = 'SELECT * FROM user_feedback WHERE 1=1'
        params = []
        
        if status_filter:
            query += ' AND status = ?'
            params.append(status_filter)
        
        if type_filter:
            query += ' AND feedback_type = ?'
            params.append(type_filter)
        
        query += ' ORDER BY submit_time DESC LIMIT ?'
        params.append(limit)
        
        cursor.execute(query, params)
        rows = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return rows
    
    def review_feedback(self, feedback_id: int, status: str, reviewer: str, 
                       comment: str = '') -> bool:
        """
        审核反馈
        
        Args:
            feedback_id: 反馈ID
            status: 审核结果 (approved/rejected)
            reviewer: 审核人用户名
            comment: 审核意见
            
        Returns:
            是否成功
        """
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute('''
                UPDATE user_feedback 
                SET status = ?, reviewer = ?, review_time = ?, review_comment = ?
                WHERE id = ?
            ''', (status, reviewer, now, comment, feedback_id))
            
            if cursor.rowcount > 0:
                # 如果审核通过，将数据写入对应的业务表
                if status == 'approved':
                    self._process_approved_feedback(conn, cursor, feedback_id)
                
                conn.commit()
                return True
            
            return False
            
        except Exception as e:
            conn.rollback()
            print(f'[ERROR] 审核反馈失败: {e}')
            raise e
        finally:
            conn.close()
    
    def _process_approved_feedback(self, conn, cursor, feedback_id: int):
        """处理已通过的反馈，将其写入对应业务"""
        cursor.execute('SELECT * FROM user_feedback WHERE id = ?', (feedback_id,))
        feedback = dict(cursor.fetchone())
        
        try:
            feedback_type = feedback['feedback_type']
            content = feedback['content']
            description = feedback.get('description', '')
            extra_data = json.loads(feedback['extra_data']) if feedback.get('extra_data') else {}
            
            if feedback_type == FeedbackType.RISK_URL.value:
                self._add_risk_url(cursor, content, description, extra_data)
                
            elif feedback_type == FeedbackType.WHITELIST.value:
                self._add_whitelist_entry(cursor, content, description, extra_data)
                
            elif feedback_type == FeedbackType.BRAND_FEATURE.value:
                self._add_brand_feature(cursor, content, description, extra_data)
                
            elif feedback_type == FeedbackType.GRAPH_RELATION.value:
                self._add_graph_relation(cursor, content, description, extra_data)
                
        except Exception as e:
            print(f'[ERROR] 处理通过的反馈失 {e}')
    
    def _add_risk_url(self, cursor, url: str, description: str, extra_data: Dict):
        """添加风险URL到特征库"""
        try:
            cursor.execute('''
                INSERT OR IGNORE INTO feature_library 
                (feature_type, feature_value, description, source, risk_weight)
                VALUES ('url', ?, ?, 'user_feedback', ?)
            ''', (url, description or f'用户反馈的风险URL', extra_data.get('risk_weight', 2.0)))
            
        except Exception as e:
            print(f'[ERROR] 添加风险URL失败: {e}')
    
    def _add_whitelist_entry(self, cursor, domain: str, description: str, extra_data: Dict):
        """添加白名单条目"""
        try:
            cursor.execute('''
                INSERT OR IGNORE INTO feature_library
                (feature_type, feature_value, description, source, risk_weight)
                VALUES ('whitelist_domain', ?, ?, 'user_feedback', -1.0)
            ''', (domain, description or f'用户反馈的白名单域名'))

        except Exception as e:
            print(f'[ERROR] 添加白名单失败: {e}')

    def _add_brand_feature(self, cursor, brand_info: str, description: str, extra_data: Dict):
        """添加品牌特征"""
        try:
            brand_name = extra_data.get('brand_name', brand_info)
            official_domain = extra_data.get('official_domain', '')

            cursor.execute('''
                INSERT OR IGNORE INTO feature_library
                (feature_type, feature_value, description, source)
                VALUES ('brand', ?, ?, 'user_feedback')
            ''', (f'{brand_name}|{official_domain}',
                  description or f'用户反馈的品牌: {brand_name}'))
            
        except Exception as e:
            print(f'[ERROR] 添加品牌特征失败: {e}')
    
    def _add_graph_relation(self, cursor, relation: str, description: str, extra_data: Dict):
        """添加关系图谱节点"""
        try:
            cursor.execute('''
                INSERT OR IGNORE INTO feature_library 
                (feature_type, feature_value, description, source)
                VALUES ('graph_relation', ?, ?, 'user_feedback')
            ''', (relation, description or f'User feedback relation: {relation}'))
            
        except Exception as e:
            print(f'[ERROR] 添加关系图谱失败: {e}')
    
    def get_feedback_stats(self) -> Dict[str, int]:
        """获取反馈统计信息"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        stats = {}
        
        cursor.execute('SELECT COUNT(*) FROM user_feedback')
        stats['total'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM user_feedback WHERE status = 'pending'")
        stats['pending'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM user_feedback WHERE status = 'approved'")
        stats['approved'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM user_feedback WHERE status = 'rejected'")
        stats['rejected'] = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) FROM user_feedback WHERE status = 'processing'")
        stats['processing'] = cursor.fetchone()[0]
        
        # 按类型统计
        for ft in FeedbackType:
            cursor.execute("SELECT COUNT(*) FROM user_feedback WHERE feedback_type = ?", (ft.value,))
            stats[f'type_{ft.value}'] = cursor.fetchone()[0]
        
        conn.close()
        return stats
    
    def delete_feedback(self, feedback_id: int) -> bool:
        """删除反馈记录"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        cursor.execute('DELETE FROM user_feedback WHERE id = ?', (feedback_id,))
        success = cursor.rowcount > 0
        
        if success:
            conn.commit()
        conn.close()
        return success


class FeedbackDialog(QDialog):
    """反馈提交对话框"""

    submitted = pyqtSignal(int)  # 反馈提交成功信号

    def __init__(self, username: str = 'anonymous', parent=None):
        super().__init__(parent)
        self.username = username
        self.palette = theme_palette()
        self.feedback_manager = FeedbackManager()

        self.setWindowTitle('📝 提交反馈')
        self.setFixedSize(580, 680)
        self.setWindowFlags(Qt.Dialog | Qt.WindowCloseButtonHint)
        self.setAttribute(Qt.WA_TranslucentBackground)

        self.init_ui()
        self.apply_styles()

    def init_ui(self):
        """初始化UI"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(16)
        
        # 背景卡片
        card = QFrame()
        card.setObjectName('FeedbackCard')
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(16)
        
        # 标题
        title = QLabel('📝 安全情报反馈')
        title.setAlignment(Qt.AlignCenter)
        title.setFont(QFont('Microsoft YaHei', 18, QFont.Bold))
        card_layout.addWidget(title)
        
        subtitle = QLabel('帮助我们共同维护网络安全环境')
        subtitle.setAlignment(Qt.AlignCenter)
        subtitle.setStyleSheet(f'color:{self.palette["text_muted"]};font-size:12px;')
        card_layout.addWidget(subtitle)
        
        # 表单区域
        form_widget = QWidget()
        form = QFormLayout(form_widget)
        form.setSpacing(14)
        form.setLabelAlignment(Qt.AlignRight | Qt.AlignVCenter)
        
        # 设置表单标签为白色，确保在深色背景上清晰可见
        _label_style = f'color:#ffffff;font-size:13px;font-weight:600;padding-right:8px;'
        
        def _make_label(text):
            lbl = QLabel(text)
            lbl.setStyleSheet(_label_style)
            return lbl
        
        # 反馈类型选择
        self.type_combo = QComboBox()
        self.type_combo.addItems([
            '🔴 风险URL举报',
            '⚪ 白名单申请',
            '🏷 品牌特征库补充',
            '🕸️ 关系图谱建议'
        ])
        self.type_combo.currentIndexChanged.connect(self.on_type_changed)
        form.addRow(_make_label('反馈类型'), self.type_combo)
        
        # 内容输入
        self.content_edit = QLineEdit()
        self.content_edit.setPlaceholderText('请输入URL或域名...')
        form.addRow(_make_label('主要内容'), self.content_edit)
        
        # 详细描述
        self.desc_edit = QTextEdit()
        self.desc_edit.setPlaceholderText(
            '请详细描述您发现的问题或建议...\n\n'
            '例如：\n'
            '- 该URL的具体风险表现\n'
            '- 为什么应该加入白名单\n'
            '- 品牌的官方域名和特征\n'
            '- 关系图谱中的关联关系'
        )
        self.desc_edit.setMaximumHeight(120)
        form.addRow(_make_label('详细描述'), self.desc_edit)
        
        # 证据信息（可选）
        self.evidence_edit = QTextEdit()
        self.evidence_edit.setPlaceholderText(
            '可选：提供相关证据（截图路径、日志片段等）...'
        )
        self.evidence_edit.setMaximumHeight(80)
        form.addRow(_make_label('证据信息'), self.evidence_edit)

        # 优先级
        priority_layout = QHBoxLayout()
        self.priority_spin = QSpinBox()
        self.priority_spin.setRange(0, 10)
        self.priority_spin.setValue(5)
        self.priority_spin.setToolTip('0=普通，10=紧急')
        priority_layout.addWidget(self.priority_spin)
        priority_label = QLabel('优先级 (0=普通, 10=紧急)')
        priority_label.setStyleSheet(f'color:{self.palette["text_muted"]};font-size:11px;')
        priority_layout.addWidget(priority_label)
        priority_layout.addStretch()
        form.addRow('', priority_layout)
        
        card_layout.addWidget(form_widget)
        
        # 按钮
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(12)
        
        cancel_btn = HoverLiftButton('取消')
        cancel_btn.setMinimumHeight(42)
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(cancel_btn)
        
        submit_btn = HoverLiftButton('提交反馈')
        submit_btn.setMinimumHeight(42)
        submit_btn.clicked.connect(self.submit)
        btn_layout.addWidget(submit_btn)
        
        card_layout.addLayout(btn_layout)
        
        main_layout.addWidget(card)
        
        # 设置阴影效果
        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(40)
        shadow.setColor(QColor(0, 0, 0, 60))
        shadow.setOffset(0, 8)
        card.setGraphicsEffect(shadow)
    
    def on_type_changed(self, index: int):
        """反馈类型改变时的处理"""
        placeholders = {
            0: '请输入可疑的钓鱼URL...',
            1: '请输入需要加入白名单的域名...',
            2: '请输入品牌名称或官方域名...',
            3: '请描述关系图谱中的关联建议...'
        }
        self.content_edit.setPlaceholderText(placeholders.get(index, '请输入内容...'))
    
    def apply_styles(self):
        """应用样式"""
        self.setStyleSheet(f'''
            QDialog {{
                background: transparent;
            }}
            QFrame#FeedbackCard {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 rgba(15,35,65,0.95), stop:1 rgba(8,22,43,0.98));
                border: 1px solid rgba(56,139,210,0.25);
                border-radius: 20px;
            }}
            QLabel[objectName="titleLabel"] {{
                color: {self.palette['text_main']};
                font-size: 18px;
                font-weight: bold;
            }}
            QComboBox {{
                background: {self.palette['input_bg']};
                border: 1px solid {self.palette['border_mid']};
                border-radius: 10px;
                padding: 8px 12px;
                color: {self.palette['text_main']};
                min-height: 32px;
            }}
            QComboBox:focus {{
                border: 1px solid {self.palette['accent_soft']};
            }}
            QComboBox::drop-down {{
                border: none;
                width: 30px;
            }}
            QComboBox QAbstractItemView {{
                background: {self.palette['panel_bg']};
                color: {self.palette['text_main']};
                selection-background-color: {self.palette['accent_soft']};
                border: 1px solid {self.palette['border_mid']};
            }}
            QLineEdit {{
                background: {self.palette['input_bg']};
                border: 1px solid {self.palette['border_mid']};
                border-radius: 10px;
                padding: 8px 12px;
                color: {self.palette['text_main']};
                min-height: 32px;
            }}
            QLineEdit:focus {{
                border: 1px solid {self.palette['accent_soft']};
            }}
            QTextEdit {{
                background: {self.palette['input_bg']};
                border: 1px solid {self.palette['border_mid']};
                border-radius: 10px;
                padding: 8px 12px;
                color: {self.palette['text_main']};
            }}
            QTextEdit:focus {{
                border: 1px solid {self.palette['accent_soft']};
            }}
            QSpinBox {{
                background: {self.palette['input_bg']};
                border: 1px solid {self.palette['border_mid']};
                border-radius: 10px;
                padding: 6px 10px;
                color: {self.palette['text_main']};
                min-width: 80px;
            }}
        ''')
    
    def paintEvent(self, event):
        """绘制圆角背景"""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(0, 0, 0, 180))
        painter.drawRoundedRect(self.rect(), 16, 16)
        super().paintEvent(event)
    
    def submit(self):
        """提交反馈"""
        content = self.content_edit.text().strip()
        if not content:
            QMessageBox.warning(self, '提示', '请填写主要内容！')
            return
        
        type_map = {
            0: FeedbackType.RISK_URL.value,
            1: FeedbackType.WHITELIST.value,
            2: FeedbackType.BRAND_FEATURE.value,
            3: FeedbackType.GRAPH_RELATION.value
        }
        
        feedback_type = type_map.get(self.type_combo.currentIndex())
        description = self.desc_edit.toPlainText().strip()
        evidence = self.evidence_edit.toPlainText().strip()
        priority = self.priority_spin.value()
        
        extra_data = {'priority': priority}
        
        try:
            feedback_id = self.feedback_manager.submit_feedback(
                feedback_type=feedback_type,
                content=content,
                description=description,
                evidence=evidence,
                submitter=self.username,
                extra_data=extra_data
            )
            
            self.submitted.emit(feedback_id)
            QMessageBox.information(self, '成功', 
                                   f'反馈已提交！\n反馈编号: #{feedback_id}\n\n感谢您的贡献'
                                   '我们会尽快审核处理')
            self.accept()
            
        except Exception as e:
            QMessageBox.critical(self, '错误', f'提交失败: {str(e)}')


class FeedbackManagementPage(QWidget):
    """反馈管理页面（用于后台管理）"""
    
    def __init__(self, username: str, role: str, parent=None):
        super().__init__(parent)
        self.username = username
        self.role = role
        self.palette = theme_palette()
        self.feedback_manager = FeedbackManager()
        
        self.init_ui()
        self.apply_styles()
        self.load_data()
    
    def init_ui(self):
        """初始化UI"""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)
        
        # 标题和统计
        header = QFrame()
        header.setObjectName('HeaderFrame')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(16, 12, 16, 12)
        
        title = QLabel('📋 反馈管理中心')
        title.setFont(QFont('Microsoft YaHei', 16, QFont.Bold))
        title.setStyleSheet(f'color:{self.palette["text_main"]};')
        header_layout.addWidget(title)
        
        header_layout.addStretch()
        
        # 统计标签
        self.stats_label = QLabel('加载..')
        self.stats_label.setStyleSheet(f'color:{self.palette["text_muted"]};font-size:12px;')
        header_layout.addWidget(self.stats_label)
        
        layout.addWidget(header)
        
        # 筛选栏
        filter_bar = QFrame()
        filter_bar.setObjectName('FilterBar')
        filter_layout = QHBoxLayout(filter_bar)
        filter_layout.setContentsMargins(12, 8, 12, 8)
        
        status_label = QLabel('状态筛选：')
        status_label.setStyleSheet(f'color:{self.palette["text_main"]};font-size:13px;')
        filter_layout.addWidget(status_label)

        self.status_combo = QComboBox()
        self.status_combo.addItems(['全部', '待审', '处理中', '已通过', '已拒绝'])
        filter_layout.addWidget(self.status_combo)
        
        filter_layout.addSpacing(20)
        type_label = QLabel('类型筛选：')
        type_label.setStyleSheet(f'color:{self.palette["text_main"]};font-size:13px;')
        filter_layout.addWidget(type_label)
        
        self.type_combo = QComboBox()
        self.type_combo.addItems(['全部', '风险URL', '白名单', '品牌特征', '关系图谱'])
        filter_layout.addWidget(self.type_combo)
        
        filter_layout.addSpacing(20)
        
        refresh_btn = HoverLiftButton('🔄 刷新')
        refresh_btn.setFixedHeight(32)
        refresh_btn.clicked.connect(self.load_data)
        filter_layout.addWidget(refresh_btn)
        
        export_btn = HoverLiftButton('📊 导出')
        export_btn.setFixedHeight(32)
        export_btn.clicked.connect(self.export_data)
        filter_layout.addWidget(export_btn)
        
        filter_layout.addStretch()
        layout.addWidget(filter_bar)
        
        # 反馈表格
        table_container = QFrame()
        table_layout = QVBoxLayout(table_container)
        table_layout.setContentsMargins(0, 0, 0, 0)
        
        self.table = QTableWidget()
        self.table.setColumnCount(9)
        self.table.setHorizontalHeaderLabels([
            'ID', '类型', '内容', '提交人', '时间', '状态', '优先级', '操作', ''
        ])
        
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(7, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(8, QHeaderView.Fixed)
        header.resizeSection(8, 180)

        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(40)
        
        table_layout.addWidget(self.table)
        layout.addWidget(table_container, 1)
        
        # 操作面板（选中行后显示
        self.action_panel = QFrame()
        self.action_panel.setVisible(False)
        action_layout = QHBoxLayout(self.action_panel)
        action_layout.setContentsMargins(12, 8, 12, 8)
        
        self.selected_info = QLabel('')
        action_layout.addWidget(self.selected_info)
        action_layout.addStretch()
        
        approve_btn = HoverLiftButton('通过')
        approve_btn.setFixedHeight(36)
        approve_btn.clicked.connect(lambda: self.review_selected('approved'))
        action_layout.addWidget(approve_btn)
        
        reject_btn = HoverLiftButton('拒绝')
        reject_btn.setFixedHeight(36)
        reject_btn.clicked.connect(lambda: self.review_selected('rejected'))
        action_layout.addWidget(reject_btn)
        
        process_btn = HoverLiftButton('处理中')
        process_btn.setFixedHeight(36)
        process_btn.clicked.connect(lambda: self.review_selected('processing'))
        action_layout.addWidget(process_btn)
        
        view_detail_btn = HoverLiftButton('👁详情')
        view_detail_btn.setFixedHeight(36)
        view_detail_btn.clicked.connect(self.view_detail)
        action_layout.addWidget(view_detail_btn)
        
        layout.addWidget(self.action_panel)
    
    def apply_styles(self):
        """应用样式"""
        self.setStyleSheet(f'''
            QWidget#FeedbackManagementPage {{
                background: transparent;
            }}
            QLabel {{
                color: {self.palette['text_main']};
            }}
            QFrame#HeaderFrame {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 rgba(15,35,65,0.85), stop:1 rgba(8,28,53,0.9));
                border: 1px solid rgba(66,195,255,0.2);
                border-radius: 14px;
            }}
            QFrame#FilterBar {{
                background: rgba(15,35,65,0.7);
                border: 1px solid rgba(56,139,210,0.15);
                border-radius: 10px;
            }}
            QFrame[actionPanel="true"] {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 rgba(40,100,180,0.2), stop:1 rgba(20,60,120,0.25));
                border: 1px solid rgba(66,195,255,0.3);
                border-radius: 10px;
            }}
            QTableWidget {{
                background: rgba(8,22,43,0.75);
                alternate-background-color: rgba(12,30,55,0.8);
                border: 1px solid rgba(56,139,210,0.18);
                border-radius: 14px;
                gridline-color: rgba(56,139,210,0.08);
                color: {self.palette['text_main']};
                font-size: 12px;
            }}
            QTableWidget::item {{
                padding: 6px 8px;
                color: {self.palette['text_main']};
            }}
            QTableWidget::item:alternate {{
                background-color: rgba(12,30,55,0.8);
                color: {self.palette['text_main']};
            }}
            QTableWidget::item:selected {{
                background: rgba(40,144,216,0.4);
            }}
            QHeaderView::section {{
                background: rgba(15,45,85,0.95);
                color: {self.palette['text_main']};
                font-size: 11px;
                font-weight: bold;
                padding: 8px 6px;
                border: 1px solid rgba(56,139,210,0.15);
                border-bottom: 2px solid {self.palette['accent_soft']};
            }}
            QComboBox {{
                background: {self.palette['input_bg']};
                border: 1px solid {self.palette['border_mid']};
                border-radius: 8px;
                padding: 6px 10px;
                color: {self.palette['text_main']};
                min-height: 28px;
            }}
            QComboBox:focus {{
                border: 1px solid {self.palette['accent_soft']};
            }}
            QComboBox QAbstractItemView {{
                background: {self.palette['panel_bg']};
                color: {self.palette['text_main']};
                selection-background-color: {self.palette['accent_soft']};
            }}
        ''')
        
        self.action_panel.setProperty('actionPanel', 'true')
        self.action_panel.style().unpolish(self.action_panel)
        self.action_panel.style().polish(self.action_panel)
    
    def load_data(self):
        """加载数据"""
        status_map = {
            0: None, 1: 'pending', 2: 'processing', 3: 'approved', 4: 'rejected'
        }
        type_map = {
            0: None, 1: 'risk_url', 2: 'whitelist', 
            3: 'brand_feature', 4: 'graph_relation'
        }
        
        status_filter = status_map.get(self.status_combo.currentIndex())
        type_filter = type_map.get(self.type_combo.currentIndex())
        
        data = self.feedback_manager.get_all_feedback(status_filter, type_filter, limit=200)
        
        self.table.setRowCount(len(data))
        
        type_names = {
            'risk_url': '🔴 风险URL',
            'whitelist': '⚪ 白名单',
            'brand_feature': '🏷️ 品牌特征',
            'graph_relation': '🕸️ 关系图谱'
        }

        status_styles = {
            'pending': ('待审', '#f59e0b'),
            'processing': ('处理中', '#3b82f6'),
            'approved': ('已审核', '#10c980'),
            'rejected': ('已审核', '#ef4444')
        }
        
        for row, item in enumerate(data):
            # ID
            self.table.setItem(row, 0, QTableWidgetItem(str(item['id'])))
            
            # 类型
            type_name = type_names.get(item['feedback_type'], item['feedback_type'])
            self.table.setItem(row, 1, QTableWidgetItem(type_name))
            
            # 内容（截断显示）
            content = item['content']
            if len(content) > 50:
                content = content[:47] + '...'
            self.table.setItem(row, 2, QTableWidgetItem(content))

            # 提交人
            self.table.setItem(row, 3, QTableWidgetItem(item['submitter']))

            # 时间
            time_str = item['submit_time'][:19] if item['submit_time'] else '--'
            self.table.setItem(row, 4, QTableWidgetItem(time_str))

            # 状态
            status_text, status_color = status_styles.get(item['status'], (item['status'], '#888'))
            status_item = QTableWidgetItem(status_text)
            status_item.setForeground(QColor(status_color))
            self.table.setItem(row, 5, status_item)

            # 优先级
            priority = item.get('priority', 0)
            prio_item = QTableWidgetItem(str(priority))
            if priority >= 8:
                prio_item.setForeground(QColor('#ef4444'))
            elif priority >= 5:
                prio_item.setForeground(QColor('#f59e0b'))
            self.table.setItem(row, 6, prio_item)

            # 操作按钮
            btn_widget = QWidget()
            btn_layout = QHBoxLayout(btn_widget)
            btn_layout.setContentsMargins(4, 4, 4, 4)
            btn_layout.setSpacing(6)

            # 所有行都显示详情按钮
            detail_btn = QPushButton('详情')
            detail_btn.setFixedSize(58, 30)
            detail_btn.setStyleSheet('background:rgba(56,139,210,0.3);color:#a9d9f7;border:1px solid rgba(66,195,255,0.25);border-radius:5px;font-size:12px;font-weight:600;')
            detail_btn.clicked.connect(lambda checked, r=row: self.show_row_detail(r))
            btn_layout.addWidget(detail_btn)

            # 待审/处理中的额外显示通过和拒绝按钮
            if item['status'] == 'pending':
                approve_btn = QPushButton('通过')
                approve_btn.setFixedSize(58, 30)
                approve_btn.setStyleSheet('background:#10c980;color:white;border:none;border-radius:5px;font-size:12px;font-weight:700;')
                approve_btn.clicked.connect(lambda checked, r=row: self.review_row(r, 'approved'))
                btn_layout.addWidget(approve_btn)

                reject_btn = QPushButton('拒绝')
                reject_btn.setFixedSize(58, 30)
                reject_btn.setStyleSheet('background:#ef4444;color:white;border:none;border-radius:5px;font-size:12px;font-weight:700;')
                reject_btn.clicked.connect(lambda checked, r=row: self.review_row(r, 'rejected'))
                btn_layout.addWidget(reject_btn)
            
            self.table.setCellWidget(row, 7, btn_widget)
            
            # 存储完整数据
            self.table.item(row, 0).setData(Qt.UserRole, item)
        
        # 更新统计
        stats = self.feedback_manager.get_feedback_stats()
        self.stats_label.setText(
            f"总计: {stats['total']} | "
            f"待审: {stats['pending']} | "
            f"通过: {stats['approved']} | "
            f"拒绝: {stats['rejected']} | "
            f"处理中: {stats['processing']}"
        )
        
        # 连接表格选择事件
        self.table.currentCellChanged.connect(self.on_selection_changed)
    
    def on_selection_changed(self, current_row, current_col, prev_row, prev_col):
        """选择变化时显示操作面板"""
        if current_row >= 0 and current_row < self.table.rowCount():
            item = self.table.item(current_row, 0)
            if item:
                data = item.data(Qt.UserRole)
                if data:
                    self.selected_info.setText(
                        f"已选 #{data['id']} | 类型: {data['feedback_type']} | "
                        f"提交人: {data['submitter']}"
                    )
                    self.action_panel.setVisible(True)
                    return

        self.action_panel.setVisible(False)

    def show_row_detail(self, row: int):
        """显示行详情"""
        item = self.table.item(row, 0)
        if not item:
            return
        
        data = item.data(Qt.UserRole)
        if not data:
            return
        
        self.view_detail_with_data(data)
    
    def view_detail(self):
        """查看当前选中项详情"""
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.warning(self, '提示', '请先选择一条反馈记录！')
            return
        self.show_row_detail(row)

    def view_detail_with_data(self, data: Dict):
        """查看详情对话框"""
        dialog = QDialog(self)
        dialog.setWindowTitle(f'反馈详情 #{data["id"]}')
        dialog.setFixedSize(600, 500)

        layout = QVBoxLayout(dialog)
        layout.setSpacing(12)

        fields = [
            ('反馈编号', f'#{data["id"]}'),
            ('反馈类型', data['feedback_type']),
            ('主要内容', data['content']),
            ('详细描述', data.get('description', '')),
            ('证据信息', data.get('evidence', '')),
            ('提交人', data['submitter']),
            ('提交时间', data.get('submit_time', '--')),
            ('当前状态', data['status']),
            ('优先级', str(data.get('priority', 0))),
            ('审核人', data.get('reviewer', '未审核')),
            ('审核时间', data.get('review_time', '--')),
            ('审核意见', data.get('review_comment', '')),
        ]
        
        for label_text, value in fields:
            field_layout = QHBoxLayout()
            
            label = QLabel(f'{label_text}')
            label.setFixedWidth(90)
            label.setStyleSheet('font-weight:bold;color:#a9d9f7;')
            field_layout.addWidget(label)
            
            value_label = QLabel(value)
            value_label.setWordWrap(True)
            value_label.setStyleSheet('color:#eef8ff;padding:4px 0;')
            field_layout.addWidget(value_label, 1)
            
            layout.addLayout(field_layout)
        
        close_btn = HoverLiftButton('关闭')
        close_btn.setFixedHeight(38)
        close_btn.clicked.connect(dialog.accept)
        layout.addWidget(close_btn)
        
        dialog.exec_()

    def _show_rejection_dialog(self):
        """显示拒绝原因输入对话框（深色主题适配）"""
        try:
            dlg = QDialog(self)
            dlg.setWindowTitle('填写意见')
            dlg.setFixedSize(440, 240)
            polish_dialog_window(dlg, min_width=420, min_height=220)

            layout = QVBoxLayout(dlg)
            layout.setContentsMargins(24, 20, 24, 16)
            layout.setSpacing(14)

            label = QLabel('请输入拒绝原因（可选）')
            label.setStyleSheet(f'color:{self.palette["text_main"]};font-size:13px;font-weight:600;')
            layout.addWidget(label)

            text_edit = QTextEdit()
            text_edit.setPlaceholderText('请描述拒绝该反馈的具体原因...')
            text_edit.setText('不符合入库标准')
            text_edit.setMinimumHeight(80)
            layout.addWidget(text_edit)

            btn_layout = QHBoxLayout()
            btn_layout.addStretch()

            cancel_btn = QPushButton('取消')
            cancel_btn.setFixedSize(90, 34)
            cancel_btn.setStyleSheet('background:rgba(100,120,150,0.3);color:#c0d8ef;border:1px solid rgba(100,140,180,0.3);border-radius:8px;font-size:12px;font-weight:600;')
            cancel_btn.clicked.connect(dlg.reject)
            btn_layout.addWidget(cancel_btn)

            ok_btn = QPushButton('确认拒绝')
            ok_btn.setFixedSize(100, 34)
            ok_btn.setStyleSheet('background:#ef4444;color:white;border:none;border-radius:8px;font-size:12px;font-weight:700;')
            ok_btn.clicked.connect(dlg.accept)
            btn_layout.addWidget(ok_btn)

            layout.addLayout(btn_layout)

            if dlg.exec_() == QDialog.Accepted:
                return text_edit.toPlainText().strip(), True
            return '', False
        except Exception as exc:
            import traceback
            print(f'[DEBUG] _show_rejection_dialog 异常: {exc}\n{traceback.format_exc()}')
            QMessageBox.warning(self, '对话框错误', f'打开拒绝原因对话框失败:\n{exc}')
            return '', False

    def review_row(self, row: int, status: str):
        """审核单行记录"""
        try:
            item = self.table.item(row, 0)
            if not item:
                return

            data = item.data(Qt.UserRole)
            if not data:
                return

            comment = ''
            if status == 'rejected':
                comment, ok = self._show_rejection_dialog()
                if not ok:
                    return

            success = self.feedback_manager.review_feedback(
                feedback_id=data['id'],
                status=status,
                reviewer=self.username,
                comment=comment
            )

            if success:
                QMessageBox.information(self, '成功',
                                       f'反馈 #{data["id"]} 已{"通过" if status == "approved" else "拒绝"}')
                self.load_data()
            else:
                QMessageBox.warning(self, '⚠️ 警告', '操作失败，请重试')
        except Exception as exc:
            import traceback
            print(f'[DEBUG] review_row 异常: {exc}\n{traceback.format_exc()}')
            QMessageBox.warning(self, '审核失败', f'审核操作过程中发生错误:\n{exc}')
    
    def review_selected(self, status: str):
        """审核当前选中的项"""
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.warning(self, '提示', '请先选择要审核的反馈')
            return
        self.review_row(row, status)
    
    def export_data(self):
        """导出数据"""
        from PyQt5.QtWidgets import QFileDialog
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, '导出反馈数据', '', 'CSV文件 (*.csv);;JSON文件 (*.json)'
        )
        
        if not file_path:
            return
        
        data = self.feedback_manager.get_all_feedback(limit=10000)
        
        if file_path.endswith('.json'):
            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        else:
            import csv
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=data[0].keys() if data else [])
                writer.writeheader()
                writer.writerows(data)
        
        QMessageBox.information(self, '成功', f'数据已导出到:\n{file_path}')


def get_feedback_manager() -> FeedbackManager:
    """获取反馈管理器单"""
    return FeedbackManager()


def open_feedback_dialog(parent=None, username: str = 'anonymous'):
    """打开反馈对话框的便捷函数"""
    dialog = FeedbackDialog(username=username, parent=parent)
    result = dialog.exec_()
    return result == QDialog.Accepted
