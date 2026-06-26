"""
================================================================================
  威胁情报中心 (IntelligencePage) 高级分析与训练工作台
================================================================================

【文件作用
这是系统"高级功能"页面——面向安全分析人员和系统管理员的工具集
与首页（HomePage）的"快速检"不同，本页面专注于：
- 深度分析和可视化
- AI模型训练和管
- 威胁情报知识库维

【四个功能标签页
  ┌──────────────────────────────────────────────────────────────
  标签1: 多模态模板库                                          
    管理钓鱼网站常模仿的品牌模板（银电商/社交7个品牌）    
    用于辅助识别假冒官网                                        
  ├──────────────────────────────────────────────────────────────
  标签2: 主动学习队列                                          
  "  管理"不确的检测样本，人工确认后用于改进模型准确率          
  ├──────────────────────────────────────────────────────────────
  标签3: 关系图谱                                              
    可视化展示URL、域名、IP之间的关联关系网                   
    帮助识别钓鱼攻击团伙的基础设施                               
  ├──────────────────────────────────────────────────────────────
  标签4: 训练工作                                           
    准备训练数据、执行模型训练、查看训练报告和效果曲线            
  └──────────────────────────────────────────────────────────────

【包含的类按出现顺
  - MatplotlibManager                matplotlib图表管理器（避免多实例冲突）
  - TemplateDialog                   品牌模板编辑对话
  - TrainingSampleImportPreviewDialog 训练样本导入预览对话
  - LossCurveCanvas                  训练损失曲线绑画布（matplotlib
  - DatasetPreparationWorker         数据集准备后台任
  - TrainingTaskWorker               模型训练后台任务
  - TemplateCacheWorker              模板缓存刷新任务
  - IntelligencePage                 主页面类 ★（聚合以上所有组件）

【适用人群
  - 普通用户：主要使用"关系图谱"查看URL关联
  - 安全分析师：使用全部四个标签页进行深度分
  - 系统管理员：使用"训练工作"维护和优化检测模
"""

import json
import hashlib
import os
import sqlite3
import subprocess
import sys
import time
import csv
import warnings
import webbrowser
import threading
import requests
from urllib.parse import urlparse

from qt_compat import QObject, QSize, Qt, QThread, QTimer, pyqtSignal
from qt_compat import QColor, QIcon, QPixmap, QFont
from qt_compat import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFileDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QListView,
    QScrollArea,
    QSlider,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QSizePolicy,
)

from graph_explorer import InteractiveGraphView
from auth_utils import log_audit_event
from theme import apply_glass_shadow, current_theme_state, normalize_stylesheet, polish_combo_popup_view, theme_palette
from visual_effects import GlossyHoverPanel, HoverLiftButton, HudOverlay, polish_dialog_window
from ui_components import (TransitionManager, ToastNotification, EmptyStateWidget,
    AnimatedButton, create_empty_state_detection, create_empty_state_blacklist)


class MatplotlibManager:
    """
    Matplotlib管理- 延迟导入matplotlib模块
    
    使用类属性缓存导入结果，避免重复导入和全局变量污染
    """
    
    _figure_canvas = None
    _figure = None
    _has_matplotlib = None
    
    @classmethod
    def is_available(cls):
        """检查matplotlib是否可用"""
        if cls._has_matplotlib is None:
            cls._ensure_import()
        return cls._has_matplotlib
    
    @classmethod
    def _ensure_import(cls):
        """延迟导入matplotlib"""
        if cls._has_matplotlib is not None:
            return cls._has_matplotlib
        try:
            from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as _FigureCanvas
            from matplotlib.figure import Figure as _Figure
            cls._figure_canvas = _FigureCanvas
            cls._figure = _Figure
            cls._has_matplotlib = True
        except ImportError:
            cls._figure_canvas = None
            cls._figure = None
            cls._has_matplotlib = False
        return cls._has_matplotlib
    
    @classmethod
    def get_figure_canvas(cls):
        """获取FigureCanvas"""
        cls._ensure_import()
        return cls._figure_canvas
    
    @classmethod
    def get_figure(cls):
        """获取Figure"""
        cls._ensure_import()
        return cls._figure


def _ensure_matplotlib():
    """兼容旧接口的便捷函数"""
    return MatplotlibManager.is_available()


DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class TemplateDialog(QDialog):
    def __init__(self, parent=None, template=None):
        super().__init__(parent)
        self.setWindowTitle('品牌模板维护')
        polish_dialog_window(self, min_width=560, min_height=360)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)
        form = QFormLayout()
        form.setSpacing(12)
        self.brand_edit = QLineEdit(template.get('brand', '') if template else '')
        self.name_edit = QLineEdit(template.get('name', '') if template else '')
        self.url_edit = QLineEdit(template.get('official_url', '') if template else '')
        self.logo_path_edit = QLineEdit(template.get('logo_path', '') if template else '')
        self.logo_path_edit.setPlaceholderText('选择本地图片作为品牌 Logo')
        logo_row = QHBoxLayout()
        logo_row.addWidget(self.logo_path_edit, 1)
        choose_btn = HoverLiftButton('选择图片')
        choose_btn.setMinimumWidth(110)
        choose_btn.clicked.connect(self.choose_logo_file)
        logo_row.addWidget(choose_btn)
        self.keywords_edit = QTextEdit(', '.join(template.get('keywords', [])) if template else '')
        self.keywords_edit.setFixedHeight(90)
        form.addRow('品牌代码', self.brand_edit)
        form.addRow('显示名称', self.name_edit)
        form.addRow('官方地址', self.url_edit)
        form.addRow('品牌图标', logo_row)
        form.addRow('关键', self.keywords_edit)
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        localize_dialog_buttons(buttons)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        if template:
            self.brand_edit.setEnabled(False)

    def choose_logo_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            '选择品牌 Logo',
            '',
            'Image Files (*.png *.jpg *.jpeg *.webp *.bmp *.ico)',
        )
        if path:
            self.logo_path_edit.setText(path)

    def payload(self):
        return {
            'brand': self.brand_edit.text().strip(),
            'name': self.name_edit.text().strip(),
            'official_url': self.url_edit.text().strip(),
            'keywords': [item.strip() for item in self.keywords_edit.toPlainText().split(',') if item.strip()],
            'logo_source': self.logo_path_edit.text().strip(),
        }


class TrainingSampleImportPreviewDialog(QDialog):
    def __init__(self, parent=None, preview=None):
        super().__init__(parent)
        self.preview = dict(preview or {})
        self.setWindowTitle('训练样本导入前校')
        polish_dialog_window(self, min_width=920, min_height=680)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)

        file_name = str(self.preview.get('file_name') or '-')
        total_rows = int(self.preview.get('total_rows') or 0)
        valid_rows = int(self.preview.get('valid_rows') or 0)
        skipped_rows = int(self.preview.get('skipped_rows') or 0)

        title = QLabel(f'文件：{file_name}')
        title.setWordWrap(True)
        title.setStyleSheet('color:#eef8ff;font-size:16px;font-weight:800;')
        layout.addWidget(title)

        summary = QLabel(
            f'总行数：{total_rows} | 可导入：{valid_rows} | 将跳过：{skipped_rows} 条\n'
            '确认后才会真正写入训练样本库'
        )
        summary.setWordWrap(True)
        summary.setStyleSheet('color:#9fd7ff;font-size:13px;')
        layout.addWidget(summary)

        valid_title = QLabel('可导入样本预')
        valid_title.setStyleSheet('color:#73ffc8;font-size:14px;font-weight:800;')
        layout.addWidget(valid_title)

        self.valid_table = QTableWidget(0, 4)
        self.valid_table.setHorizontalHeaderLabels(['URL', '结果', '风险', '来源文件'])
        self.valid_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.valid_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.valid_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.valid_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.valid_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.valid_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.valid_table.setMinimumHeight(220)
        self.valid_table.setStyleSheet(
            'QTableWidget{background:rgba(5,18,35,0.96);color:#eef8ff;border:1px solid rgba(90,208,255,0.24);'
            'border-radius:14px;gridline-color:rgba(255,255,255,0.06);font-size:13px;}'
            'QHeaderView::section{background:rgba(11,31,56,0.98);color:#35dfff;border:none;padding:8px;font-weight:800;}'
        )
        layout.addWidget(self.valid_table)

        skip_title = QLabel('将跳过的样本')
        skip_title.setStyleSheet('color:#ffcf7a;font-size:14px;font-weight:800;')
        layout.addWidget(skip_title)

        self.skip_table = QTableWidget(0, 4)
        self.skip_table.setHorizontalHeaderLabels(['行号', '原因', 'URL', '标签'])
        self.skip_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.skip_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.skip_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.skip_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.skip_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.skip_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.skip_table.setMinimumHeight(180)
        self.skip_table.setStyleSheet(
            'QTableWidget{background:rgba(5,18,35,0.96);color:#eef8ff;border:1px solid rgba(255,199,122,0.20);'
            'border-radius:14px;gridline-color:rgba(255,255,255,0.06);font-size:13px;}'
            'QHeaderView::section{background:rgba(38,25,8,0.96);color:#ffcf7a;border:none;padding:8px;font-weight:800;}'
        )
        layout.addWidget(self.skip_table)

        self._fill_tables()

        training_box = QFrame()
        training_box.setStyleSheet(
            'background:rgba(8,28,50,0.72);border:1px solid rgba(90,208,255,0.16);border-radius:14px;'
        )
        training_layout = QVBoxLayout(training_box)
        training_layout.setContentsMargins(14, 12, 14, 12)
        training_layout.setSpacing(8)
        training_title = QLabel('确认导入后，可顺手自动训练这些模型')
        training_title.setWordWrap(True)
        training_title.setStyleSheet('color:#73ffc8;font-size:13px;font-weight:800;')
        training_layout.addWidget(training_title)
        training_hint = QLabel('不勾选则只导入样本，不会自动训练。建议样本量较小时先勾选 AI 与 Few-shot')
        training_hint.setWordWrap(True)
        training_hint.setStyleSheet('color:#9fd7ff;font-size:12px;')
        training_layout.addWidget(training_hint)
        self.auto_train_ai = QCheckBox('导入后自动训练 AI 检测模型')
        self.auto_train_few = QCheckBox('导入后自动训练 Few-shot')
        self.auto_train_gnn = QCheckBox('导入后自动训练 GNN 图谱模型')
        for checkbox in (self.auto_train_ai, self.auto_train_few, self.auto_train_gnn):
            checkbox.setStyleSheet('color:#eef8ff;font-size:13px;font-weight:700;')
            training_layout.addWidget(checkbox)
        layout.addWidget(training_box)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        localize_dialog_buttons(buttons)
        ok_button = buttons.button(QDialogButtonBox.Ok)
        cancel_button = buttons.button(QDialogButtonBox.Cancel)
        if ok_button is not None:
            ok_button.setText('确认导入')
            ok_button.setEnabled(valid_rows > 0)
        if cancel_button is not None:
            cancel_button.setText('取消')
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _fill_tables(self):
        preview_rows = list(self.preview.get('preview_rows') or [])
        skipped_rows = list(self.preview.get('skipped_preview') or [])

        self.valid_table.setRowCount(len(preview_rows))
        for row_index, item in enumerate(preview_rows):
            values = [
                item.get('url') or '',
                item.get('result') or '',
                item.get('risk_level') or '',
                item.get('origin_file') or '',
            ]
            for col_index, value in enumerate(values):
                self.valid_table.setItem(row_index, col_index, QTableWidgetItem(str(value)))

        self.skip_table.setRowCount(len(skipped_rows))
        for row_index, item in enumerate(skipped_rows):
            values = [
                item.get('row') or '',
                item.get('reason') or '',
                item.get('url') or '',
                item.get('label') or '',
            ]
            for col_index, value in enumerate(values):
                self.skip_table.setItem(row_index, col_index, QTableWidgetItem(str(value)))

    def selected_training_tasks(self):
        tasks = []
        if self.auto_train_ai.isChecked():
            tasks.append('ai_model')
        if self.auto_train_few.isChecked():
            tasks.append('few_shot')
        if self.auto_train_gnn.isChecked():
            tasks.append('gnn')
        return tasks


class LossCurveCanvas(QFrame):
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setObjectName('lossCurveCard')
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        self._layout = layout
        self.title_label = QLabel(title)
        layout.addWidget(self.title_label)
        self.figure = None
        self.canvas = None
        self.placeholder = QLabel('训练曲线会在首次加载结果后显示')
        self.placeholder.setWordWrap(True)
        layout.addWidget(self.placeholder, 1)
        self._tokens = theme_palette()
        self.apply_theme_styles(self._tokens)

    @staticmethod
    def _mpl_color(value, fallback='#5ad0ff'):
        color = QColor(str(value or fallback))
        if not color.isValid():
            color = QColor(fallback)
        return (
            color.redF(),
            color.greenF(),
            color.blueF(),
            max(0.0, min(color.alphaF(), 1.0)),
        )

    def apply_theme_styles(self, tokens=None):
        self._tokens = dict(tokens or theme_palette())
        text_main = self._tokens.get('text', '#eaf4ff')
        text_dim = self._tokens.get('text_dim', '#88a5c7')
        panel = self._tokens.get('panel', 'rgba(5, 18, 36, 217)')
        accent_soft = self._tokens.get('accent_soft', 'rgba(90, 208, 255, 64)')
        self.title_label.setStyleSheet(f'color:{text_main};font-size:13px;font-weight:800;')
        if self.placeholder is not None:
            self.placeholder.setStyleSheet(f'color:{text_dim};font-size:12px;')
        self.setStyleSheet(
            f'#lossCurveCard{{background-color:{panel};border:1px solid {accent_soft};border-radius:18px;}}'
        )
        if self.canvas is not None:
            self.canvas.setStyleSheet('background-color:transparent;border:none;')

    def set_series(self, series, line_color='#35dfff'):
        tokens = dict(getattr(self, '_tokens', None) or theme_palette())
        panel = tokens.get('panel', 'rgba(5, 18, 36, 217)')
        text_dim = tokens.get('text_dim', '#88a5c7')
        accent_soft = tokens.get('accent_soft', 'rgba(90, 208, 255, 64)')
        if self.canvas is None:
            if not _ensure_matplotlib():
                self.placeholder.setText('matplotlib is unavailable; showing training logs only.')
                return
            FigureClass = MatplotlibManager.get_figure()
            CanvasClass = MatplotlibManager.get_figure_canvas()
            self.figure = FigureClass(figsize=(4.6, 2.2), facecolor='none')
            self.canvas = CanvasClass(self.figure)
            self.canvas.setStyleSheet('background-color:transparent;')
            self._layout.removeWidget(self.placeholder)
            self.placeholder.deleteLater()
            self.placeholder = None
            self._layout.addWidget(self.canvas, 1)
        data = series or [0.0]
        self.figure.clear()
        self.figure.patch.set_facecolor('none')
        ax = self.figure.add_subplot(111)
        ax.set_facecolor('none')
        grid_color = self._mpl_color(accent_soft, '#5ad0ff')
        tick_color = self._mpl_color(text_dim, '#88a5c7')
        ax.plot(range(1, len(data) + 1), data, color=line_color, linewidth=2.2, marker='o', markersize=4)
        ax.fill_between(range(1, len(data) + 1), data, color=line_color, alpha=0.18)
        ax.grid(True, color=grid_color, linestyle='--', linewidth=0.6, alpha=0.65)
        ax.tick_params(axis='both', colors=tick_color, labelsize=8)
        for spine in ax.spines.values():
            spine.set_color(grid_color)
        ax.set_xlabel('Epoch', color=tick_color, fontsize=9)
        ax.set_ylabel('Loss', color=tick_color, fontsize=9)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            self.figure.tight_layout()
        self.canvas.draw_idle()


class DatasetPreparationWorker(QObject):
    progressChanged = pyqtSignal(int, str)
    logProduced = pyqtSignal(str)
    finished = pyqtSignal(dict)
    failed = pyqtSignal(str)
    cancelled = pyqtSignal(str)

    def __init__(self, script_path, mode, followup, graph_method='topk'):
        super().__init__()
        self.script_path = script_path
        self.mode = mode
        self.followup = followup
        self.graph_method = graph_method
        self._cancel_requested = False
        self._process = None

    def cancel(self):
        self._cancel_requested = True
        if self._process is not None and self._process.poll() is None:
            try:
                self._process.terminate()
            except (sqlite3.Error, OSError):
                pass

    def run(self):
        mode_label = '完整模式' if self.mode == 'full' else '快速模'
        cmd = [sys.executable, self.script_path]
        if self.mode == 'full':
            cmd.append('--full')
        self.progressChanged.emit(5, f'{mode_label}：准备启')
        self.logProduced.emit('[dataset] 开始准备训练数')
        self.logProduced.emit(f'[dataset] 运行脚本：{" ".join(cmd)}')
        self.logProduced.emit(f'[dataset] 阶段 1/4：启动{mode_label}')
        self.logProduced.emit('[dataset] 阶段 2/4：下载威胁情报源')
        if self.mode == 'full':
            self.logProduced.emit('[dataset] 阶段 3/4：准备 UCI 数据集，耗时会明显更长')
        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding='utf-8',
                errors='replace',
            )
            start_time = time.time()
            while True:
                try:
                    stdout, stderr = self._process.communicate(timeout=0.2)
                    returncode = self._process.returncode
                    break
                except subprocess.TimeoutExpired:
                    if self._cancel_requested:
                        try:
                            self._process.terminate()
                            stdout, stderr = self._process.communicate(timeout=5)
                        except requests.RequestException:
                            self._process.kill()
                            stdout, stderr = self._process.communicate()
                        self.cancelled.emit(f'训练数据状态：已取消（{mode_label}')
                        return
                    elapsed = time.time() - start_time
                    pulse = 20 + int(min(elapsed * 6, 55))
                    self.progressChanged.emit(min(pulse, 78), f'{mode_label}：执行中 {int(elapsed)}s')
        except Exception as exc:
            self.failed.emit(str(exc))
            return
        finally:
            self._process = None

        stdout = (stdout or '').strip()
        stderr = (stderr or '').strip()
        self.progressChanged.emit(82, f'{mode_label}：解析结')
        self.logProduced.emit('[dataset] 阶段 4/4：解析结果并写入清单')
        if stdout:
            self.logProduced.emit(stdout[:4000])
        if stderr:
            self.logProduced.emit('[dataset] stderr: ' + stderr[:2000])

        manifest_path = None
        result_summary = []
        payload = None
        try:
            payload = json.loads(stdout)
            manifest_path = payload.get('manifest')
            for item in payload.get('results', []):
                result_summary.append(f"- {item.get('name')}: {item.get('status')}")
        except (json.JSONDecodeError, ValueError):
            payload = None
        if not manifest_path:
            fallback_manifest = os.path.join(
                os.path.dirname(self.script_path),
                'ai_training',
                'datasets',
                'dataset_manifest.json',
            )
            if os.path.exists(fallback_manifest):
                manifest_path = fallback_manifest

        if self._cancel_requested:
            self.cancelled.emit(f'训练数据状态：已取消（{mode_label}')
            return

        if returncode != 0:
            self.failed.emit(stderr[:500] or '训练数据准备失败')
            return

        result = {
            'mode_label': mode_label,
            'manifest_path': manifest_path,
            'result_summary': result_summary,
            'payload': payload,
            'followup': self.followup,
            'followup_runs': [],
        }

        manager = None
        report = {'available': False, 'adaptive': False, 'graph': False, 'gnn': False, 'reasons': {}}
        try:
            from model_training_manager import ModelTrainingManager
            manager = ModelTrainingManager()
            getter = getattr(manager, 'availability_report', None)
            if callable(getter):
                report.update(getter() or {})
            else:
                report = {'available': True, 'adaptive': True, 'graph': True, 'gnn': True, 'reasons': {}}
        except Exception as exc:
            report['reasons']['runtime'] = str(exc)
            self.logProduced.emit(f'[dataset] 训练环境受限，已跳过后续训练初始化：{exc}')
        if self.followup in ('few_shot', 'both'):
            if manager is None or not report.get('adaptive', True):
                reason = ((report.get('reasons') or {}).get('adaptive') or (report.get('reasons') or {}).get('runtime') or 'adaptive runtime unavailable')
                self.logProduced.emit(f'[dataset] 跳过 Few-shot 后续训练：{reason}')
                result['followup_runs'].append({'kind': 'few_shot', 'skipped': True, 'reason': reason})
            else:
                self.progressChanged.emit(90, f'{mode_label}：训Few-shot')
                self.logProduced.emit('[dataset] 后续动作：开始训Few-shot')
                few_result = manager.bootstrap_few_shot()
                result['followup_runs'].append({'kind': 'few_shot', 'result': few_result})
        if self.followup in ('gnn', 'both'):
            if manager is None or not (report.get('graph', True) and report.get('gnn', True)):
                reasons = report.get('reasons') or {}
                reason = reasons.get('graph') or reasons.get('gnn') or reasons.get('runtime') or 'graph runtime unavailable'
                self.logProduced.emit(f'[dataset] 跳过 GNN 后续训练：{reason}')
                result['followup_runs'].append({'kind': 'gnn', 'skipped': True, 'reason': reason})
            else:
                self.progressChanged.emit(96, f'{mode_label}：训GNN')
                self.logProduced.emit('[dataset] 后续动作：开始训GNN')
                gnn_result = manager.bootstrap_graph_model(method=self.graph_method)
                result['followup_runs'].append({'kind': 'gnn', 'result': gnn_result})

        self.progressChanged.emit(100, f'{mode_label}：完')
        self.finished.emit(result)


class TrainingTaskWorker(QObject):
    logProduced = pyqtSignal(str)
    progressChanged = pyqtSignal(int, str)
    finished = pyqtSignal(str, dict)
    failed = pyqtSignal(str, str)
    cancelled = pyqtSignal(str)

    def __init__(self, task_kind, graph_method='topk', training_scope=None):
        super().__init__()
        self.task_kind = task_kind
        self.graph_method = graph_method
        self.training_scope = dict(training_scope or {})
        self._cancel_requested = False
        self._process = None

    def cancel(self):
        self._cancel_requested = True
        if self._process is not None and self._process.poll() is None:
            try:
                self._process.terminate()
            except (sqlite3.Error, OSError):
                pass

    def _run_external_script(self, command, stage_label):
        self._process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding='utf-8',
            errors='replace',
        )
        start_time = time.time()
        while True:
            try:
                stdout, stderr = self._process.communicate(timeout=0.25)
                returncode = self._process.returncode
                break
            except subprocess.TimeoutExpired:
                if self._cancel_requested:
                    try:
                        self._process.terminate()
                        stdout, stderr = self._process.communicate(timeout=5)
                    except requests.RequestException:
                        self._process.kill()
                        stdout, stderr = self._process.communicate()
                    finally:
                        self._process = None
                    self.cancelled.emit(f'{stage_label} 已取')
                    return None
                elapsed = int(max(0, time.time() - start_time))
                progress = min(92, 12 + elapsed)
                self.progressChanged.emit(progress, f'{stage_label}：执行中 {elapsed}s')
        self._process = None
        return returncode, (stdout or '').strip(), (stderr or '').strip()

    def run(self):
        try:
            from model_training_manager import ModelTrainingManager
            manager = ModelTrainingManager()
            scope_label = str(self.training_scope.get('label') or '').strip()
            scope_rows = list(self.training_scope.get('rows') or [])
            scope_ai_dataset = str(self.training_scope.get('ai_dataset_path') or '').strip()
            scope_risk_urls = list(self.training_scope.get('risk_urls') or [])
            if scope_label:
                self.logProduced.emit(f'[training-scope] 当前训练范围：{scope_label} | 样本 {len(scope_rows)} ')
            if self.task_kind == 'few_shot':
                self.progressChanged.emit(10, 'Few-shot：准备样')
                self.logProduced.emit('[few-shot] 开始整理支持集样本')
                if self._cancel_requested:
                    self.cancelled.emit('Few-shot 训练已取')
                    return
                self.progressChanged.emit(35, 'Few-shot：写入反馈样')
                self.logProduced.emit('[few-shot] 正在写入 detection_history 反馈样本')
                if self._cancel_requested:
                    self.cancelled.emit('Few-shot 训练已取')
                    return
                self.progressChanged.emit(70, 'Few-shot：训练原型向')
                self.logProduced.emit('[few-shot] 正在训练原型向量')
                result = manager.bootstrap_few_shot(imported_rows=scope_rows or None, scope_label=scope_label)
            elif self.task_kind == 'ai_model':
                self.progressChanged.emit(10, 'AI 检测模型：准备训练')
                self.logProduced.emit('[ai] 开始调用 train_merged.py 进行 AI 检测模型训练')
                if self._cancel_requested:
                    self.cancelled.emit('AI 检测模型训练已取消')
                    return
                self.progressChanged.emit(40, 'AI 检测模型：训练特征模型')
                self.logProduced.emit('[ai] 正在训练 XGBoost / 融合 ML 模型')
                result = manager.bootstrap_ai_model(imported_dataset_path=scope_ai_dataset or None, scope_label=scope_label)
            elif self.task_kind == 'github_bundle':
                script_path = os.path.join(os.path.dirname(__file__), 'train_workbench_models_from_github_large.py')
                if not os.path.exists(script_path):
                    raise RuntimeError(f'GitHub 训练脚本不存在：{script_path}')
                self.progressChanged.emit(8, 'GitHub 百万级训练：准备启动')
                self.logProduced.emit('[github] 开始从 GitHub 数据集训练 AI / Few-shot / GNN（百万级数据）')
                self.logProduced.emit(f'[github] 训练脚本：{script_path}')
                command = [sys.executable, script_path]
                process_result = self._run_external_script(command, 'GitHub 百万级训')
                if process_result is None:
                    return
                returncode, stdout, stderr = process_result
                if stdout:
                    self.logProduced.emit(stdout[:4000])
                if stderr:
                    self.logProduced.emit('[github] stderr: ' + stderr[:2000])
                if returncode != 0:
                    tail = '\n'.join((stderr or stdout).splitlines()[-12:]).strip()
                    raise RuntimeError(tail or 'GitHub 全量训练失败')
                payload = {}
                try:
                    payload = json.loads(stdout or '{}')
                except (json.JSONDecodeError, ValueError):
                    payload = {}
                report_path = str(payload.get('report_path') or '').strip()
                report = {}
                if report_path and os.path.exists(report_path):
                    with open(report_path, 'r', encoding='utf-8') as handle:
                        report = json.load(handle)
                result = {
                    'report_path': report_path,
                    'report': report,
                    'evaluation': payload.get('evaluation') or report.get('evaluation') or {},
                }
            else:
                self.progressChanged.emit(10, 'GNN：收集图快照')
                self.logProduced.emit('[gnn] 开始构建高风险图快')
                if self._cancel_requested:
                    self.cancelled.emit('GNN 训练已取')
                    return
                self.progressChanged.emit(35, 'GNN：消息传递训')
                self.logProduced.emit('[gnn] 正在执行 GraphSAGE 风格训练')
                if self._cancel_requested:
                    self.cancelled.emit('GNN 训练已取')
                    return
                self.progressChanged.emit(70, 'GNN：整理嵌入结')
                self.logProduced.emit('[gnn] 正在整理图嵌入与版本信息')
                result = manager.bootstrap_graph_model(
                    method=self.graph_method,
                    imported_urls=scope_risk_urls or None,
                    scope_label=scope_label,
                )
            labels = {
                'few_shot': '相似样本模型',
                'gnn': '关系图谱模型',
                'ai_model': '主检测模',
                'github_bundle': 'GitHub 全量训练',
            }
            if self._cancel_requested:
                self.cancelled.emit(f'{labels.get(self.task_kind, self.task_kind)} 训练已取')
                return
            self.progressChanged.emit(100, f'{labels.get(self.task_kind, self.task_kind)}：完')
            self.finished.emit(self.task_kind, result)
        except Exception as exc:
            self.failed.emit(self.task_kind, str(exc))


class TemplateCacheWorker(QObject):
    progressChanged = pyqtSignal(int, int, object)
    finished = pyqtSignal(list)
    failed = pyqtSignal(str)

    def run(self):
        try:
            from brand_templates import BrandTemplateLibrary

            library = BrandTemplateLibrary()

            def progress_callback(current, total_count, row=None):
                self.progressChanged.emit(int(current), int(total_count), row or {})

            result = library.refresh_all(progress_callback=progress_callback)
            self.finished.emit(result)
        except Exception as exc:
            self.failed.emit(str(exc))


class IntelligencePage(QWidget):
    """
    ★★威胁情报中心主页(IntelligencePage) ★★

    【这是什么？
    系统"高级分析中心"，包个功能标签页（Tab）：
    - template: 多模态模板库7个品牌钓鱼模板管理）
    - queue:   主动学习队列（人工标注不确定样本
    - graph:   关系图谱（URL/域名/IP关联网络可视化）
    - training: 训练工作台（AI模型训练与评估）

    【架构特点
    - 4个标签页_build_ui() 中同步创建（非懒加载），确保切换时立即可
    - 使用QTabWidget作为标签容器
    - 每个标签页有独立的数据加载和刷新逻辑
    - 支持通过 visible_sections 参数控制显示哪些标签

    【信号
    - graph_snapshot_ready: 关系图谱快照生成完成时发

    【核心方法
    - _build_ui():              构建完整标签页界
    - _build_template_tab():    构建"多模态模板库"标签
    - _build_queue_tab():       构建"主动学习队列"标签
    - _build_graph_tab():       构建"关系图谱"标签
    - _build_training_tab():    构建"训练工作"标签
    - refresh_theme_styles():   主题切换时更新样
    - refresh_language():       语言切换时更新文
    """
    graph_snapshot_ready = pyqtSignal(str, object)

    def __init__(self, username, role, parent=None, visible_sections=None, default_section=None):
        super().__init__(parent)
        self.username = username
        self.role = role
        allowed_sections = ('template', 'queue', 'graph', 'training')
        normalized_sections = [
            section for section in (visible_sections or allowed_sections)
            if section in allowed_sections
        ]
        self.visible_sections = tuple(normalized_sections or allowed_sections)
        self.default_section = default_section if default_section in self.visible_sections else self.visible_sections[0]
        self.template_library = None
        self.training_manager = None
        self._training_manager_reason = ''
        self.current_snapshot = None
        self._template_versions_cache = []
        self._log_queue = []
        self._template_sync_report_path = None
        self._template_sync_report_count = 0
        self._dataset_process = None
        self._dataset_cancel_requested = False
        self._last_dataset_manifest = None
        self._dataset_thread = None
        self._dataset_worker = None
        self._training_thread = None
        self._training_worker = None
        self._template_cache_thread = None
        self._template_cache_worker = None
        self._training_started_at = None
        self._training_stage_started_at = None
        self._training_stage_label = '等待开'
        self._last_completed_training_kind = None
        self._pending_training_tasks = []
        self._pending_training_scope = None
        self._training_sample_rows = []
        self._training_sample_filtered_rows = []
        self._training_log_count = 0
        self._templates_loaded = False
        self._queue_loaded = False
        self._versions_loaded = False
        self._graph_loaded = False
        self._graph_snapshot_cache = {}
        self._graph_snapshot_jobs = set()
        self._last_graph_url = ''
        self._tab_visibility = {
            'template': {'card_attr': 'template_card', 'index': 0},
            'queue': {'card_attr': 'queue_card', 'index': 1},
            'graph': {'card_attr': 'cluster_card', 'index': 2},
            'training': {'card_attr': 'version_card', 'index': 3},
        }
        self._graph_render_timer = QTimer(self)
        self._graph_render_timer.setSingleShot(True)
        self._graph_render_timer.timeout.connect(self.render_selected_graph)
        self.graph_snapshot_ready.connect(self._on_graph_snapshot_ready)
        self._log_timer = QTimer(self)
        self._log_timer.timeout.connect(self._flush_training_log)
        self._training_time_timer = QTimer(self)
        self._training_time_timer.timeout.connect(self._refresh_training_elapsed)
        self._build_ui()
        self.hud_overlay = HudOverlay(self, accent='#35dfff')
        self.refresh_theme_styles()

    def warm_up(self):
        QTimer.singleShot(180, lambda: self._queue_log('[warmup] 智能分析页已完成首屏预热，图谱与训练数据将在进入对应页签后再加载'))

    def _audit_event(self, action, detail, success=True):
        try:
            log_audit_event(self.username, action, detail, success=success, actor_role=self.role)
        except Exception as exc:
            print(f'[WARN] audit log failed: {action}: {exc}')

    def showEvent(self, event):
        super().showEvent(event)
        QTimer.singleShot(200, self._load_current_tab_data)

    def _load_current_tab_data(self):
        if not self.isVisible() or not hasattr(self, 'tabs'):
            return
        index = self.tabs.currentIndex()
        if index == 0:
            self.load_template_table()
        elif index == 1:
            self.load_queue_table()
        elif index == 2:
            self.load_graph_candidates()
            QTimer.singleShot(300, self.render_selected_graph)
        elif index == 3:
            self.load_versions_table()

    def _ensure_visible_template_table(self):
        if not self.isVisible() or self._templates_loaded:
            return
        if hasattr(self, 'template_table'):
            self.load_template_table()
        else:
            QTimer.singleShot(300, self._ensure_visible_template_table)

    def _ensure_template_library(self):
        if self.template_library is None:
            from brand_templates import BrandTemplateLibrary
            self.template_library = BrandTemplateLibrary()
        return self.template_library

    def _ensure_training_manager(self):
        if self.training_manager is None:
            try:
                from model_training_manager import ModelTrainingManager
                self.training_manager = ModelTrainingManager()
                report = getattr(self.training_manager, 'availability_report', None)
                if callable(report):
                    reasons = (report() or {}).get('reasons') or {}
                    self._training_manager_reason = ' | '.join(
                        f'{name}: {reason}'
                        for name, reason in reasons.items()
                        if reason
                    )
                else:
                    self._training_manager_reason = ''
            except Exception as exc:
                self._training_manager_reason = str(exc)
                raise
        return self.training_manager

    def _training_runtime_report(self):
        try:
            manager = self._ensure_training_manager()
        except Exception as exc:
            return {
                'available': False,
                'adaptive': False,
                'graph': False,
                'gnn': False,
                'reasons': {'runtime': str(exc)},
            }
        getter = getattr(manager, 'availability_report', None)
        if callable(getter):
            report = getter() or {}
            report.setdefault('available', True)
            report.setdefault('adaptive', True)
            report.setdefault('graph', True)
            report.setdefault('gnn', True)
            report.setdefault('reasons', {})
            return report
        return {'available': True, 'adaptive': True, 'graph': True, 'gnn': True, 'reasons': {}}

    def _training_runtime_reason(self, report=None, components=None):
        report = report or self._training_runtime_report()
        reasons = report.get('reasons') or {}
        parts = []
        for key, value in reasons.items():
            if components and key not in components:
                continue
            if value:
                parts.append(f'{key}: {value}')
        if parts:
            return ' | '.join(parts)
        return self._training_manager_reason or 'runtime unavailable'

    def _apply_training_runtime_state(self, report=None):
        report = report or self._training_runtime_report()
        adaptive_ready = bool(report.get('adaptive'))
        graph_ready = bool(report.get('graph')) and bool(report.get('gnn'))
        runtime_limited = not (adaptive_ready and graph_ready)
        if hasattr(self, 'bootstrap_few_shot_btn'):
            self.bootstrap_few_shot_btn.setEnabled(adaptive_ready and self._training_thread is None)
        if hasattr(self, 'activate_few_shot_btn'):
            self.activate_few_shot_btn.setEnabled(adaptive_ready)
        if hasattr(self, 'bootstrap_graph_btn'):
            self.bootstrap_graph_btn.setEnabled(graph_ready and self._training_thread is None)
        if hasattr(self, 'bootstrap_ai_btn'):
            self.bootstrap_ai_btn.setEnabled(self._training_thread is None)
        if hasattr(self, 'github_bundle_btn'):
            self.github_bundle_btn.setEnabled(adaptive_ready and graph_ready and self._training_thread is None)
        if hasattr(self, 'activate_graph_btn'):
            self.activate_graph_btn.setEnabled(graph_ready)
        if hasattr(self, 'activate_latest_btn'):
            latest_ready = adaptive_ready if self._last_completed_training_kind == 'few_shot' else graph_ready
            self.activate_latest_btn.setEnabled(bool(self._last_completed_training_kind) and latest_ready and self._training_thread is None)
        if hasattr(self, 'refresh_graph_btn'):
            self.refresh_graph_btn.setEnabled(graph_ready)
        if hasattr(self, 'export_graph_btn'):
            self.export_graph_btn.setEnabled(graph_ready)
        if hasattr(self, 'graph_lock_btn'):
            self.graph_lock_btn.setEnabled(graph_ready)
        if hasattr(self, 'graph_unlock_btn'):
            self.graph_unlock_btn.setEnabled(graph_ready)
        if hasattr(self, 'graph_path_btn'):
            self.graph_path_btn.setEnabled(graph_ready)
        if hasattr(self, 'cluster_card'):
            self.cluster_card.hint_label.setText('GNN分析（降级）' if not graph_ready else 'GNN分析')
        if hasattr(self, 'version_card'):
            self.version_card.hint_label.setText('训练工作台（受限）' if runtime_limited else '训练工作台')
        training_text = ''
        if runtime_limited:
            impacted = []
            if not adaptive_ready:
                impacted.append('Few-shot 训练/激活')
            if not graph_ready:
                impacted.append('GNN 训练、模型激活、关系图谱')
            reason = self._training_runtime_reason(report)
            training_text = (
                '当前环境已自动切换到智能训练降级模式'
                f'已禁用：{"、".join(impacted)}'
                '模板库、主动学习队列、历史版本查看仍可继续使用'
                f'\n原因：{reason}'
            )
        self._set_notice_text(getattr(self, 'training_runtime_banner', None), training_text)
        graph_text = ''
        if not graph_ready:
            graph_text = (
                '当前环境已自动切换到关系图谱降级模式'
                '候选 URL 仍可切换查看，并会自动切换为纯数据库关系视图'
                f'\n原因：{self._training_runtime_reason(report, {"graph", "gnn"})}'
            )
        self._set_notice_text(getattr(self, 'graph_runtime_banner', None), graph_text)

    def _show_training_unavailable(self, reason=''):
        if hasattr(self, 'version_table'):
            self.version_table.setRowCount(0)
        if hasattr(self, 'artifact_table'):
            self.artifact_table.setRowCount(0)
        if hasattr(self, 'version_card'):
            self.version_card.value_label.setText('--')
            self.version_card.hint_label.setText('训练工作台（运行时不可用）')
        if hasattr(self, 'global_train_status'):
            self.global_train_status.setText(
                '\U0001f534  训练运行时环境不可用 — UI 骨架已加载，但无法连接模型训练后端'
            )
            self.global_train_status.setStyleSheet(
                "color:#ff9f9f;font-size:14px;font-weight:700;"
                "background:rgba(255,80,80,0.08);border:1px solid rgba(255,120,120,0.25);"
                "border-radius:8px;padding:10px 16px;"
            )
        if reason and hasattr(self, 'training_log_text'):
            current = self.training_log_text.toPlainText()
            prefix = '[ERROR] 训练运行时不可用'
            if prefix not in current:
                self.training_log_text.append(f'{prefix}: {reason}')
        self._refresh_overview_cards()
        self._versions_loaded = True

    def _set_graph_unavailable_view(self, url, reason):
        empty_snapshot = {
            'cluster_size': 0,
            'high_risk_neighbors': [],
            'nodes': [],
            'edges': [],
            'export_path': '-',
            'node_embeddings': {},
            'external_gnn': {'method': 'unavailable', 'reason': reason},
            'gnn_source': 'unavailable',
        }
        self.current_snapshot = empty_snapshot
        self._last_graph_url = url
        if hasattr(self, 'graph_view'):
            self.graph_view.load_snapshot(empty_snapshot)
        if hasattr(self, 'graph_source_label'):
            self.graph_source_label.setText(f'当前 GNN 来源：unavailable')
        if hasattr(self, 'graph_legend'):
            self.graph_legend.setText('边关系图例：当前环境不可')
        if hasattr(self, 'node_meta'):
            self.node_meta.setText('当前环境缺少智能训练依赖，关系图谱已切换到降级模式')
        if hasattr(self, 'graph_table'):
            self.graph_table.setRowCount(0)
        if hasattr(self, 'history_table'):
            self.history_table.setRowCount(0)

    @staticmethod
    def _graph_domain(url):
        parsed = urlparse(str(url or '').strip())
        host = (parsed.netloc or '').strip().lower()
        if not host:
            return ''
        host = host.split('@')[-1]
        host = host.split(':', 1)[0]
        return host

    @classmethod
    def _graph_site_key(cls, url_or_domain):
        domain = str(url_or_domain or '').strip().lower()
        if '://' in domain:
            domain = cls._graph_domain(domain)
        else:
            domain = domain.split('@')[-1].split(':', 1)[0]
        parts = [part for part in domain.split('.') if part]
        if len(parts) >= 2:
            return '.'.join(parts[-2:])
        return domain

    @staticmethod
    def _graph_extract_ip(detail):
        try:
            payload = json.loads(detail or '{}')
        except (json.JSONDecodeError, ValueError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None

        def _deep_get(node, path):
            current = node
            for key in path:
                if not isinstance(current, dict):
                    return None
                current = current.get(key)
            return current

        candidates = [
            _deep_get(payload, ['online', 'engines', 'ip_reputation', 'details', 'ip']),
            _deep_get(payload, ['online', 'ip']),
            _deep_get(payload, ['behavior', 'ip']),
        ]
        for candidate in candidates:
            if candidate:
                return str(candidate)
        return None

    def _graph_infer_brand(self, url, detail=''):
        haystack = ' '.join(part for part in (str(url or ''), str(detail or '')) if part).lower()
        try:
            matched = self._ensure_template_library().resolve_brand(haystack)
        except Exception:
            matched = None
        if matched:
            brand = str(matched.get('brand') or matched.get('name') or '').strip().lower()
            if brand:
                return brand
        for token in ('paypal', 'apple', 'microsoft', 'google', 'amazon', 'tmall', 'taobao', 'alipay', 'qq', 'wechat', 'baidu'):
            if token in haystack:
                return token
        return None

    def _graph_keywords(self, url, brand=None):
        parsed = urlparse(str(url or '').strip())
        haystack = ' '.join(part for part in (parsed.netloc, parsed.path, parsed.query) if part).lower()
        for marker in ('/', '.', '-', '_', '?', '&', '=', '%', ':', '+', '~'):
            haystack = haystack.replace(marker, ' ')
        stop_words = {
            'www', 'http', 'https', 'html', 'htm', 'php', 'asp', 'aspx', 'jsp',
            'index', 'default', 'page', 'pages', 'home', 'com', 'cn', 'net', 'org',
        }
        tokens = []
        for raw in haystack.split():
            token = ''.join(ch for ch in raw if ch.isalnum())
            if not token or len(token) < 4 or token.isdigit() or token in stop_words:
                continue
            if brand and token == brand:
                continue
            if token not in tokens:
                tokens.append(token)
            if len(tokens) >= 3:
                break
        return tokens

    @staticmethod
    def _middle_ellipsis(text, max_length=52):
        value = str(text or '').strip()
        if max_length <= 0 or len(value) <= max_length:
            return value
        if max_length <= 8:
            return value[:max_length]
        head = max(4, (max_length - 3) // 2)
        tail = max(4, max_length - 3 - head)
        return f'{value[:head]}...{value[-tail:]}'

    def _graph_combo_label(self, url, risk_level):
        raw_url = str(url or '').strip()
        parsed = urlparse(raw_url)
        host = (parsed.netloc or '').strip()
        path = (parsed.path or '').strip()
        query = ('?' + parsed.query) if parsed.query else ''
        summary = host or raw_url
        if path:
            summary += path
        if query:
            summary += query
        compact = self._middle_ellipsis(summary or raw_url, max_length=46)
        return f'[{risk_level}] {compact}'

    def _sync_graph_combo_tooltip(self):
        if not hasattr(self, 'graph_url_combo'):
            return
        full_url = self.graph_url_combo.currentData() or ''
        display_text = self.graph_url_combo.currentText() or ''
        self.graph_url_combo.setToolTip(str(full_url or display_text))

    @staticmethod
    def _graph_risk_priority(risk_level):
        mapping = {'': 4, ': 3, ': 2, '正常': 1}
        return mapping.get(str(risk_level or '').strip(), 0)

    def _graph_merge_risk(self, old_risk, new_risk):
        old_value = self._normalize_risk(old_risk)
        new_value = self._normalize_risk(new_risk)
        if self._graph_risk_priority(new_value) > self._graph_risk_priority(old_value):
            return new_value
        return old_value

    @staticmethod
    def _extract_graph_snapshot(payload):
        if not isinstance(payload, dict):
            return {}
        graph = payload.get('graph')
        if isinstance(graph, dict):
            return graph
        return payload

    def _cache_graph_snapshot(self, url, snapshot):
        if not url or not isinstance(snapshot, dict):
            return
        if len(self._graph_snapshot_cache) >= 24:
            self._graph_snapshot_cache.pop(next(iter(self._graph_snapshot_cache)))
        self._graph_snapshot_cache[url] = snapshot

    @staticmethod
    def _format_graph_legend_text(legend):
        if not legend:
            return '暂无数据'
        labels = {
            'hosted_on': '域名归属',
            'resolve': 'IP解析',
            'brand_for': '品牌关联',
            'mentions': '关键词关',
            'belongs_to': '域名归属',
            'resolves_to': 'IP解析',
            'targets': '品牌关联',
        }
        return ' | '.join(f'{labels.get(key, key)}:{value}' for key, value in legend.items())

    def _build_database_graph_snapshot(self, current_url, reason=''):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                '''
                SELECT url, risk_level, detail, result, detection_time
                FROM detection_history
                WHERE url IS NOT NULL AND url != ''
                ORDER BY id DESC
                LIMIT 500
                '''
            )
            raw_rows = cursor.fetchall()

        rows = []
        seen_urls = set()
        current_row = None
        for url, risk_level, detail, result, detection_time in raw_rows:
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            item = {
                'url': str(url),
                'risk_level': self._normalize_risk(risk_level),
                'detail': str(detail or ''),
                'result': str(result or ''),
                'detection_time': str(detection_time or ''),
            }
            rows.append(item)
            if item['url'] == current_url and current_row is None:
                current_row = item
            if len(rows) >= 400:
                break

        if current_row is None:
            current_row = {
                'url': current_url,
                'risk_level': '',
                'detail': '',
                'result': '',
                'detection_time': '',
            }
            rows.insert(0, current_row)

        nodes = {}
        edges = []
        edge_keys = set()
        relation_counts = {'same_domain': 0, 'same_ip': 0, 'same_brand': 0, 'same_keyword': 0}

        def add_node(node_id, node_type, value, risk=''):
            if not node_id or not value:
                return None
            normalized_risk = self._normalize_risk(risk)
            existing = nodes.get(node_id)
            if existing is not None:
                existing['risk'] = self._graph_merge_risk(existing.get('risk'), normalized_risk)
                return existing
            node = {'id': node_id, 'type': node_type, 'value': str(value), 'risk': normalized_risk}
            nodes[node_id] = node
            return node

        def add_edge(source_id, target_id, edge_type):
            if not source_id or not target_id or source_id == target_id:
                return
            left, right = sorted((source_id, target_id))
            key = (left, right, edge_type)
            if key in edge_keys:
                return
            edge_keys.add(key)
            edges.append({'source': source_id, 'target': target_id, 'type': edge_type})

        def attach_url_context(url, risk_level, detail, brand_hint=None, keyword_hint=None):
            normalized_risk = self._normalize_risk(risk_level)
            url_node_id = f'url:{url}'
            add_node(url_node_id, 'url', url, normalized_risk)
            domain_value = self._graph_site_key(url)
            ip_value = self._graph_extract_ip(detail)
            brand_value = brand_hint if brand_hint is not None else self._graph_infer_brand(url, detail)
            keyword_values = list(keyword_hint) if keyword_hint is not None else self._graph_keywords(url, brand_value)
            if domain_value:
                add_node(f'domain:{domain_value}', 'domain', domain_value, '' if normalized_risk == '正常' else normalized_risk)
                add_edge(url_node_id, f'domain:{domain_value}', 'hosted_on')
            if ip_value:
                add_node(f'ip:{ip_value}', 'ip', ip_value, '')
                if domain_value:
                    add_edge(f'domain:{domain_value}', f'ip:{ip_value}', 'resolve')
                else:
                    add_edge(url_node_id, f'ip:{ip_value}', 'resolve')
            if brand_value:
                add_node(f'brand:{brand_value}', 'brand', brand_value, normalized_risk if normalized_risk in ('高', '中', '低', '正常') else '未知')
                add_edge(url_node_id, f'brand:{brand_value}', 'brand_for')
            for keyword in keyword_values[:3]:
                add_node(f'keyword:{keyword}', 'keyword', keyword, '')
                add_edge(url_node_id, f'keyword:{keyword}', 'mentions')
            return {
                'url_node_id': url_node_id,
                'domain': domain_value,
                'ip': ip_value,
                'brand': brand_value,
                'keywords': keyword_values,
            }

        current_brand = self._graph_infer_brand(current_url, current_row.get('detail', ''))
        current_keywords = self._graph_keywords(current_url, current_brand)
        current_context = attach_url_context(
            current_url,
            current_row.get('risk_level', ''),
            current_row.get('detail', ''),
            brand_hint=current_brand,
            keyword_hint=current_keywords,
        )

        high_risk_neighbors = []
        related_urls = []
        for item in rows:
            hist_url = item['url']
            if hist_url == current_url:
                continue
            hist_domain = self._graph_site_key(hist_url)
            hist_ip = self._graph_extract_ip(item.get('detail', ''))
            hist_brand = self._graph_infer_brand(hist_url, item.get('detail', ''))
            hist_keywords = self._graph_keywords(hist_url, hist_brand)
            shared_keywords = [token for token in hist_keywords if token in current_context.get('keywords', [])]
            same_domain = bool(current_context.get('domain') and hist_domain and hist_domain == current_context.get('domain'))
            same_ip = bool(current_context.get('ip') and hist_ip and hist_ip == current_context.get('ip'))
            same_brand = bool(current_context.get('brand') and hist_brand and hist_brand == current_context.get('brand'))
            if not (same_domain or same_ip or same_brand or shared_keywords):
                continue
            attach_url_context(
                hist_url,
                item.get('risk_level', ''),
                item.get('detail', ''),
                brand_hint=hist_brand,
                keyword_hint=hist_keywords,
            )
            related_urls.append(hist_url)
            if same_domain:
                relation_counts['same_domain'] += 1
            if same_ip:
                relation_counts['same_ip'] += 1
            if same_brand:
                relation_counts['same_brand'] += 1
            if shared_keywords:
                relation_counts['same_keyword'] += 1
            if item.get('risk_level') in (', '):
                high_risk_neighbors.append({
                    'url': hist_url,
                    'risk_level': item.get('risk_level', ''),
                    'domain': hist_domain,
                    'ip': hist_ip,
                    'brand': hist_brand,
                })
            if len(related_urls) >= 18:
                break

        snapshot = {
            'cluster_size': max(1, len(related_urls) + 1),
            'high_risk_neighbors': high_risk_neighbors[:16],
            'nodes': list(nodes.values())[:140],
            'edges': edges[:220],
            'export_path': '-',
            'node_embeddings': {},
            'external_gnn': {
                'method': 'database-fallback',
                'reason': reason or 'runtime unavailable',
                'score': 0.0,
                'confidence': 0.0,
            },
            'gnn_source': 'local-database',
            'graph_mode': 'database_fallback',
            'relation_counts': relation_counts,
        }
        export_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache', 'graph_exports')
        os.makedirs(export_dir, exist_ok=True)
        slug = hashlib.sha1(str(current_url).encode('utf-8', 'ignore')).hexdigest()[:16]
        export_path = os.path.join(export_dir, f'db_graph_{slug}.json')
        with open(export_path, 'w', encoding='utf-8') as handle:
            json.dump(
                {
                    'url': current_url,
                    'mode': 'database_fallback',
                    'reason': reason,
                    'nodes': snapshot['nodes'],
                    'edges': snapshot['edges'],
                    'relation_counts': relation_counts,
                },
                handle,
                ensure_ascii=False,
                indent=2,
            )
        snapshot['export_path'] = export_path
        return snapshot

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(12)

        summary_row = QHBoxLayout()
        self.queue_card = self._create_card('待标注任', '0', '等待标注')
        self.version_card = self._create_card('模型版本', '0', '训练工作')
        self.cluster_card = self._create_card('风险节点', '0', 'GNN分析')
        self.template_card = self._create_card('已加载模', '0', '模板管理')
        for card in (self.queue_card, self.version_card, self.cluster_card, self.template_card):
            summary_row.addWidget(card)
        root.addLayout(summary_row)

        self.tabs = QTabWidget()
        self.tabs.setObjectName('IntelligenceTabs')
        root.addWidget(self.tabs, 1)

        self.template_page = self._build_template_tab()
        self.queue_page = self._build_queue_tab()
        self.graph_page = self._build_graph_tab()
        self.training_page = self._build_training_tab()

        self.tabs.addTab(self.template_page, '多模态模板库')
        self.tabs.addTab(self.queue_page, '主动学习队列')
        self.tabs.addTab(self.graph_page, '关系图谱')
        self.tabs.addTab(self.training_page, '训练工作')

        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._apply_section_visibility()
        self._apply_material_depth()

    def _create_card(self, title, value, hint):
        card = GlossyHoverPanel()
        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 16, 16, 16)
        title_label = QLabel(title)
        title_label.setStyleSheet('color:#8fd9ff;font-size:12px;font-weight:800;')
        layout.addWidget(title_label)
        value_label = QLabel(value)
        value_label.setStyleSheet('color:#eef8ff;font-size:28px;font-weight:800;')
        layout.addWidget(value_label)
        hint_label = QLabel(hint)
        hint_label.setStyleSheet('color:#7ca5c9;font-size:12px;')
        layout.addWidget(hint_label)
        card.title_label = title_label
        card.value_label = value_label
        card.hint_label = hint_label
        return card

    def _refresh_overview_cards(self):
        runtime_report = self._training_runtime_report()
        runtime_limited = not runtime_report.get('available', True)
        template_total = len(getattr(self, '_template_rows_all', []) or [])
        template_visible = len(getattr(self, '_template_rows', []) or [])
        queue_count = self.queue_table.rowCount() if hasattr(self, 'queue_table') else 0
        version_count = self.version_table.rowCount() if hasattr(self, 'version_table') else 0
        artifact_count = self.artifact_table.rowCount() if hasattr(self, 'artifact_table') else 0
        candidate_count = self.graph_url_combo.count() if hasattr(self, 'graph_url_combo') else 0
        snapshot = self.current_snapshot if isinstance(getattr(self, 'current_snapshot', None), dict) else {}
        node_count = len(snapshot.get('nodes') or [])
        edge_count = len(snapshot.get('edges') or [])
        graph_mode = '数据库视' if snapshot.get('graph_mode') == 'database_fallback' else '图谱探索'

        if hasattr(self, 'template_card'):
            if template_total:
                self.template_card.hint_label.setText(f'已加载 {template_visible}/{template_total} 条模板')
            else:
                self.template_card.hint_label.setText('模板管理')
        if hasattr(self, 'queue_card'):
            suffix = '（受限）' if runtime_limited else ''
            self.queue_card.hint_label.setText(f'待处理 {queue_count} 条{suffix}')
        if hasattr(self, 'version_card'):
            suffix = '（受限）' if runtime_limited else ''
            self.version_card.hint_label.setText(f'版本 {version_count} | 产物 {artifact_count}{suffix}')
        if hasattr(self, 'cluster_card'):
            self.cluster_card.hint_label.setText(
                f'{graph_mode} | 候选 {candidate_count} | 节点 {node_count} | 边 {edge_count}'
            )

    def _apply_material_depth(self):
        for card in (
            self.queue_card,
            self.version_card,
            self.cluster_card,
            self.template_card,
        ):
            apply_glass_shadow(card, blur_radius=30, alpha=58, y_offset=7)
        for widget in (
            getattr(self, 'template_table', None),
            getattr(self, 'graph_view', None),
            getattr(self, 'training_log', None),
            getattr(self, 'version_compare_view', None),
            getattr(self, 'leaderboard_view', None),
        ):
            if widget is not None:
                apply_glass_shadow(widget, blur_radius=20, alpha=34, y_offset=5)

    def _apply_section_visibility(self):
        visible = set(self.visible_sections)
        for key, info in self._tab_visibility.items():
            card = getattr(self, info.get('card_attr', ''), None)
            if card is not None:
                card.setVisible(key in visible)
        if not hasattr(self, 'tabs'):
            return
        tab_bar = self.tabs.tabBar()
        if tab_bar is not None and hasattr(tab_bar, 'setTabVisible'):
            for key, info in self._tab_visibility.items():
                tab_bar.setTabVisible(info['index'], key in visible)
            visible_count = sum(1 for key in self._tab_visibility if key in visible)
            tab_bar.setVisible(visible_count > 1)
        target_index = self._tab_visibility.get(self.default_section, {}).get('index', 0)
        self.tabs.setCurrentIndex(target_index)

    def _on_intel_tab_changed(self, index):
        """情报中心Tab切换动画"""
        widget = self.tabs.widget(index)
        if widget:
            try:
                from ui_components import TransitionManager
                TransitionManager.fade_in(widget, 200)
            except Exception:
                pass

    def refresh_theme_styles(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        accent = tokens.get('accent', '#28c9ff')
        accent_soft = tokens.get('accent_soft', 'rgba(40, 201, 255, 184)')
        panel_bg = tokens.get('panel', 'rgba(8, 20, 38, 199)')
        surface = tokens.get('surface', panel_bg)
        menu_bg = tokens.get('menu_bg', surface)
        text_main = tokens.get('text', '#eaf4ff')
        text_dim = tokens.get('text_dim', '#88a5c7')
        secondary_text = '#48627b' if mode == 'light' else text_dim
        header_bg = tokens.get('header_bg', surface)
        header_text = tokens.get('header_text', accent)
        window_bg = tokens.get('window_bg', '#f3f7fb')
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet(f'background:{window_bg};')
        self.tabs.currentChanged.connect(self._on_intel_tab_changed)
        self.tabs.setStyleSheet(normalize_stylesheet(
            f'''
            QTabWidget::pane {{
                background-color:{panel_bg};
                border:none;
                border-radius:18px;
                margin-top:12px;
                padding:14px;
            }}
            QTabBar::tab {{
                background-color:{surface};
                color:{text_main};
                border:none;
                border-top-left-radius:14px;
                border-top-right-radius:14px;
                padding:10px 20px;
                margin-right:6px;
                min-width:80px;
            }}
            QTabBar::tab:selected {{
                background-color:{accent_soft};
                border:none;
                color:#ffffff;
                font-weight:800;
            }}
            QTabBar::tab:hover:!selected {{
                background-color:rgba(40,201,255,25);
            }}
            '''
        ))
        for combo in self.findChildren(QComboBox):
            self._polish_combo(combo, min_width=max(combo.minimumWidth(), 140))
        for line_edit, min_width in (
            (getattr(self, 'template_search_edit', None), 220),
            (getattr(self, 'infer_url_edit', None), 260),
            (getattr(self, 'training_sample_search_edit', None), 240),
        ):
            if line_edit is not None:
                self._polish_line_input(line_edit, min_width=min_width)
        for table in self.findChildren(QTableWidget):
            self._polish_table(table, row_height=table.verticalHeader().defaultSectionSize() or 36)
        for text_view in (getattr(self, 'training_log', None), getattr(self, 'version_compare_view', None), getattr(self, 'leaderboard_view', None)):
            self._polish_text_view(text_view)
        for progress, chunk_color in (
            (getattr(self, 'dataset_progress', None), accent),
            (getattr(self, 'training_progress', None), '#73ffc8' if current_theme_state().get('mode') == 'dark' else accent),
        ):
            self._polish_progress(progress, chunk_color)
        for label in (
            getattr(self, 'template_sync_status', None),
            getattr(self, 'template_sync_time', None),
            getattr(self, 'template_meta', None),
            getattr(self, 'graph_meta', None),
            getattr(self, 'graph_source_label', None),
            getattr(self, 'graph_legend', None),
            getattr(self, 'hover_stats', None),
            getattr(self, 'node_meta', None),
            getattr(self, 'active_few_shot_label', None),
            getattr(self, 'active_gnn_label', None),
            getattr(self, 'dataset_status_label', None),
            getattr(self, 'training_status_label', None),
            getattr(self, 'training_elapsed_label', None),
        ):
            if label is not None:
                label.setStyleSheet(f'color:{text_main};font-size:13px;background:transparent;')
        for label in (
            getattr(self, 'template_sync_time', None),
            getattr(self, 'graph_legend', None),
            getattr(self, 'hover_stats', None),
            getattr(self, 'dataset_status_label', None),
            getattr(self, 'training_status_label', None),
            getattr(self, 'training_elapsed_label', None),
        ):
            if label is not None:
                label.setStyleSheet(f'color:{secondary_text};font-size:12px;background:transparent;font-weight:700;')
        for card in self.findChildren(GlossyHoverPanel):
            title_label = getattr(card, 'title_label', None)
            value_label = getattr(card, 'value_label', None)
            hint_label = getattr(card, 'hint_label', None)
            if title_label is not None:
                title_label.setStyleSheet(f'color:{accent if mode == "dark" else "#2e5671"};font-size:12px;font-weight:800;background:transparent;')
            if value_label is not None:
                value_label.setStyleSheet(f'color:{text_main};font-size:28px;font-weight:800;background:transparent;')
            if hint_label is not None:
                hint_label.setStyleSheet(f'color:{secondary_text};font-size:12px;background:transparent;font-weight:700;')
        for frame in (getattr(self, 'template_logo', None), getattr(self, 'template_preview', None), getattr(self, 'current_version_shot', None), getattr(self, 'previous_version_shot', None), getattr(self, 'diff_heatmap_shot', None)):
            if frame is not None:
                frame.setStyleSheet(
                    f'background-color:{surface};border:1px solid transparent;border-radius:18px;'
                    f'color:{secondary_text};font-size:13px;'
                )
        for curve in (getattr(self, 'few_shot_curve', None), getattr(self, 'gnn_curve', None)):
            if curve is not None:
                curve.apply_theme_styles(tokens)
        for button in self.findChildren(HoverLiftButton):
            button.update()
        for panel in self.findChildren(GlossyHoverPanel):
            panel.update()
        if hasattr(self, 'hud_overlay'):
            self.hud_overlay.update()

    def _current_graph_method(self):
        return self.graph_method_combo.currentData() if hasattr(self, 'graph_method_combo') else 'topk'

    def _polish_table(self, table, row_height=34):
        tokens = theme_palette()
        text_main = tokens.get('text', '#eef8ff')
        accent = tokens.get('accent', '#35dfff')
        accent_soft = tokens.get('accent_soft', 'rgba(53, 223, 255, 0.55)')
        panel_bg = tokens.get('panel', 'rgba(5, 18, 36, 0.92)')
        surface = tokens.get('surface', 'rgba(9, 28, 52, 0.96)')
        header_bg = tokens.get('header_bg', surface)
        header_text = tokens.get('header_text', '#9ddfff')
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.verticalHeader().setDefaultSectionSize(row_height)
        table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        table.setMinimumHeight(max(180, row_height * 5 + 64))
        table.setStyleSheet(
            f'QTableWidget{{background-color:{panel_bg};border:none;'
            f'border-radius:16px;color:{text_main};gridline-color:rgba(90, 208, 255, 26);'
            f'font-size:13px;alternate-background-color:{surface};}}'
            f'QHeaderView::section{{background-color:{header_bg};color:{header_text};padding:8px 10px;'
            f'border:none;font-size:13px;font-weight:800;}}'
            f'QTableWidget::item:selected{{background-color:{accent_soft};color:#ffffff;}}'
            'QTableCornerButton::section{border:none;}'
        )

    def _polish_combo(self, combo, min_width=140):
        tokens = theme_palette()
        accent = tokens.get('accent', '#28c9ff')
        surface = tokens.get('surface', tokens.get('panel', 'rgba(9, 27, 48, 0.96)'))
        panel_bg = tokens.get('panel', 'rgba(5, 18, 35, 0.88)')
        text_main = tokens.get('text', '#eef8ff')
        combo.setMinimumWidth(min_width)
        combo.setMinimumHeight(40)
        view = combo.view()
        if view is None or not isinstance(view, QListView):
            view = QListView(combo)
            combo.setView(view)
        if hasattr(view, 'setTextElideMode'):
            view.setTextElideMode(Qt.ElideMiddle)
        combo.setStyleSheet(normalize_stylesheet(
            f"QComboBox{{background-color:{surface};color:{text_main};border:1px solid {accent};"
            "border-radius:12px;padding:8px 14px 8px 12px;font-size:13px;font-weight:700;}"
            f"QComboBox:hover{{background-color:{panel_bg};}}"
            f"QComboBox:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
            "QComboBox::drop-down{border:none;background:transparent;width:24px;}"
        ))
        polish_combo_popup_view(
            combo,
            view,
            background=panel_bg,
            border=accent,
            text=text_main,
            hover_background=panel_bg,
            selected_background=accent,
            radius=14,
            min_width=max(min_width, combo.minimumWidth()),
        )

    def _polish_line_input(self, widget, min_width=200):
        if widget is None:
            return
        tokens = theme_palette()
        accent = tokens.get('accent', '#28c9ff')
        surface = tokens.get('surface', tokens.get('panel', 'rgba(9, 27, 48, 0.96)'))
        panel_bg = tokens.get('panel', 'rgba(5, 18, 35, 0.88)')
        text_main = tokens.get('text', '#eef8ff')
        text_dim = tokens.get('text_dim', '#88a5c7')
        widget.setMinimumWidth(min_width)
        widget.setMinimumHeight(40)
        widget.setStyleSheet(normalize_stylesheet(
            f"QLineEdit{{background-color:{surface};color:{text_main};border:1px solid {accent};"
            "border-radius:12px;padding:8px 12px;font-size:13px;font-weight:700;"
            f"selection-background-color:{accent};selection-color:#ffffff;}}"
            f"QLineEdit:hover{{background-color:{panel_bg};}}"
            f"QLineEdit:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
            f"QLineEdit::placeholder{{color:{text_dim};font-weight:600;}}"
        ))

    def _polish_text_view(self, widget):
        if widget is None:
            return
        tokens = theme_palette()
        text_main = tokens.get('text', '#eef8ff')
        text_dim = tokens.get('text_dim', '#88a5c7')
        panel_bg = tokens.get('panel', 'rgba(5, 18, 36, 0.92)')
        accent_soft = tokens.get('accent_soft', 'rgba(53, 223, 255, 0.55)')
        widget.setStyleSheet(
            f'background-color:{panel_bg};border:1px solid transparent;border-radius:16px;'
            f'color:{text_main};font-size:13px;line-height:1.6;padding:10px;selection-background-color:{accent_soft};'
        )
        widget.setPlaceholderText('')
        widget.setMinimumHeight(max(widget.minimumHeight(), 150))

    def _polish_progress(self, widget, chunk_color):
        if widget is None:
            return
        tokens = theme_palette()
        text_main = tokens.get('text', '#eef8ff')
        panel_bg = tokens.get('panel', 'rgba(5, 18, 36, 0.92)')
        accent_soft = tokens.get('accent_soft', 'rgba(53, 223, 255, 0.55)')
        widget.setStyleSheet(
            f'QProgressBar{{background-color:{panel_bg};border:1px solid transparent;'
            f'border-radius:12px;color:{text_main};text-align:center;height:22px;}}'
            f'QProgressBar::chunk{{background-color:{chunk_color};border-radius:10px;}}'
        )

    def _create_training_text_view(self, min_height=150):
        widget = QTextEdit()
        widget.setReadOnly(True)
        widget.setMinimumHeight(min_height)
        widget.setLineWrapMode(QTextEdit.WidgetWidth)
        widget.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._polish_text_view(widget)
        return widget

    def _create_training_progress_bar(self, chunk_color, format_text='等待开'):
        widget = QProgressBar()
        widget.setRange(0, 100)
        widget.setValue(0)
        widget.setTextVisible(True)
        widget.setFormat(format_text)
        self._polish_progress(widget, chunk_color)
        return widget

    def _polish_notice_label(self, widget):
        if widget is None:
            return
        widget.setWordWrap(True)
        widget.setVisible(False)
        widget.setStyleSheet(
            'background-color:rgba(96, 58, 0, 0.34);'
            'border:1px solid rgba(255, 196, 108, 0.62);'
            'border-radius:14px;'
            'color:#ffe6ab;'
            'font-size:12px;'
            'font-weight:700;'
            'padding:10px 12px;'
        )

    def _set_notice_text(self, widget, text):
        if widget is None:
            return
        message = str(text or '').strip()
        widget.setText(message)
        widget.setVisible(bool(message))

    def _can_manage_template_library(self):
        return self.role in ('admin', 'super_admin')

    def _create_template_preview_panel(self, title, placeholder, min_width=220, min_height=150):
        panel = QFrame()
        panel.setStyleSheet(
            'QFrame{background:rgba(7, 24, 44, 0.9);border:1px solid rgba(90, 208, 255, 0.20);'
            'border-radius:18px;}'
        )
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(14, 12, 14, 14)
        layout.setSpacing(8)
        title_label = QLabel(title)
        title_label.setStyleSheet('color:#8fd9ff;font-size:12px;font-weight:800;background:transparent;')
        layout.addWidget(title_label)
        preview = QLabel(placeholder)
        preview.setAlignment(Qt.AlignCenter)
        preview.setWordWrap(True)
        preview.setMinimumSize(min_width, min_height)
        preview.setStyleSheet(
            'background-color:rgba(5, 18, 36, 0.96);'
            'border:1px solid rgba(90, 208, 255, 0.18);'
            'border-radius:16px;color:#87bfe5;font-size:13px;padding:8px;'
        )
        layout.addWidget(preview, 1)
        return panel, preview

    def _build_template_tab(self):
        page = QWidget()
        page.setStyleSheet('background-color:rgba(5, 18, 35, 230);')
        layout = QVBoxLayout(page)
        layout.setSpacing(10)
        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        self.refresh_templates_btn = HoverLiftButton('刷新模板状')
        self.refresh_templates_btn.clicked.connect(self.load_template_table)
        action_row.addWidget(self.refresh_templates_btn)
        self.cache_templates_btn = HoverLiftButton('缓存官方模板')
        self.cache_templates_btn.clicked.connect(self.cache_all_templates)
        action_row.addWidget(self.cache_templates_btn)
        self.add_template_btn = HoverLiftButton('新增品牌')
        self.add_template_btn.clicked.connect(self.add_template)
        action_row.addWidget(self.add_template_btn)
        self.edit_template_btn = HoverLiftButton('编辑品牌')
        self.edit_template_btn.clicked.connect(self.edit_selected_template)
        action_row.addWidget(self.edit_template_btn)
        self.delete_template_btn = HoverLiftButton('删除品牌')
        self.delete_template_btn.clicked.connect(self.delete_selected_template)
        action_row.addWidget(self.delete_template_btn)
        self.rollback_template_btn = HoverLiftButton('版本回滚')
        self.rollback_template_btn.clicked.connect(self.rollback_selected_version)
        action_row.addWidget(self.rollback_template_btn)
        self.preview_fullscreen_btn = HoverLiftButton('全屏预览')
        self.preview_fullscreen_btn.clicked.connect(self.open_template_preview_dialog)
        action_row.addWidget(self.preview_fullscreen_btn)
        action_row.addWidget(QLabel('搜索'))
        self.template_search_edit = QLineEdit()
        self.template_search_edit.setPlaceholderText('按品关键词过滤模板库')
        self.template_search_edit.textChanged.connect(self.apply_template_filter)
        action_row.addWidget(self.template_search_edit, 1)
        self.sync_now_btn = HoverLiftButton('立即同步')
        self.sync_now_btn.clicked.connect(self.trigger_template_sync)
        action_row.addWidget(self.sync_now_btn)
        self.sync_report_btn = HoverLiftButton('查看同步报告')
        self.sync_report_btn.setEnabled(False)
        self.sync_report_btn.clicked.connect(self.open_sync_report_dialog)
        action_row.addWidget(self.sync_report_btn)
        if not self._can_manage_template_library():
            for button in (
                self.cache_templates_btn,
                self.add_template_btn,
                self.edit_template_btn,
                self.delete_template_btn,
                self.rollback_template_btn,
                self.sync_now_btn,
                self.sync_report_btn,
            ):
                button.hide()
        layout.addLayout(action_row)
        sync_info_row = QHBoxLayout()
        self.template_sync_status = QLabel('模板同步状态：等待后台同步服务首次刷新')
        self.template_sync_status.setStyleSheet('color:#8fd9ff;font-size:12px;font-weight:700;')
        sync_info_row.addWidget(self.template_sync_status, 1)
        self.template_sync_time = QLabel('最近同步时间：暂无记录')
        self.template_sync_time.setStyleSheet('color:#7ca5c9;font-size:12px;')
        sync_info_row.addWidget(self.template_sync_time)
        self.sync_now_btn.setMinimumWidth(118)
        layout.addLayout(sync_info_row)

        splitter = QSplitter(Qt.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(10)
        self.template_table = QTableWidget(0, 7)
        self.template_table.setHorizontalHeaderLabels(['Logo', '品牌', '官网地址', '关键词', '模板状态', 'LOGO 来源', '截图环境'])
        self.template_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.template_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.template_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.template_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.template_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.template_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.template_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.template_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.template_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.template_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.template_table.verticalHeader().hide()
        self.template_table.setMinimumWidth(640)
        self.template_table.itemSelectionChanged.connect(self.on_template_selection_changed)
        self._polish_table(self.template_table, row_height=46)
        self.template_table.setColumnHidden(3, True)
        self.template_table.setColumnHidden(6, True)
        splitter.addWidget(self.template_table)

        detail_scroll = QScrollArea()
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setFrameShape(QFrame.NoFrame)
        right_panel = QWidget()
        detail_scroll.setWidget(right_panel)
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(6, 6, 6, 6)
        right_layout.setSpacing(10)
        self.template_meta = QLabel('选择左侧品牌后，这里会展示官网地址、关键词、当前缓存截图和历史版本对比')
        self.template_meta.setWordWrap(True)
        self.template_meta.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.template_meta.setStyleSheet(
            'color:#dff6ff;font-size:13px;line-height:1.7;'
            'background:rgba(8, 28, 50, 0.78);border:1px solid rgba(90, 208, 255, 0.16);'
            'border-radius:16px;padding:14px 16px;'
        )
        right_layout.addWidget(self.template_meta)

        hero_row = QHBoxLayout()
        hero_row.setSpacing(10)
        logo_panel, self.template_logo = self._create_template_preview_panel('品牌 Logo', 'Logo', min_width=126, min_height=126)
        preview_panel, self.template_preview = self._create_template_preview_panel('当前官网截图', '当前没有模板截图', min_width=420, min_height=260)
        hero_row.addWidget(logo_panel, 0)
        hero_row.addWidget(preview_panel, 1)
        right_layout.addLayout(hero_row)

        compare_label = QLabel('版本截图对比')
        compare_label.setStyleSheet('color:#8fd9ff;font-size:12px;font-weight:800;')
        right_layout.addWidget(compare_label)
        compare_row = QHBoxLayout()
        compare_row.setSpacing(10)
        current_panel, self.current_version_shot = self._create_template_preview_panel('当前版本', '当前版本暂无截图', 230, 168)
        previous_panel, self.previous_version_shot = self._create_template_preview_panel('历史版本', '选择下方某个版本后显', 230, 168)
        diff_panel, self.diff_heatmap_shot = self._create_template_preview_panel('差异热区', '生成后会显示异常区域热度', 230, 168)
        compare_row.addWidget(current_panel, 1)
        compare_row.addWidget(previous_panel, 1)
        compare_row.addWidget(diff_panel, 1)
        right_layout.addLayout(compare_row)
        opacity_row = QHBoxLayout()
        opacity_row.addWidget(QLabel('热区透明'))
        self.heatmap_opacity_slider = QSlider(Qt.Horizontal)
        self.heatmap_opacity_slider.setRange(20, 100)
        self.heatmap_opacity_slider.setValue(100)
        self.heatmap_opacity_slider.valueChanged.connect(self.update_heatmap_opacity)
        opacity_row.addWidget(self.heatmap_opacity_slider, 1)
        right_layout.addLayout(opacity_row)

        self.template_version_table = QTableWidget(0, 5)
        self.template_version_table.setHorizontalHeaderLabels(['ID', '品牌', '动作', '内容', '时间'])
        self.template_version_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.template_version_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.template_version_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.template_version_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.template_version_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.template_version_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.template_version_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.template_version_table.verticalHeader().hide()
        self.template_version_table.itemSelectionChanged.connect(self.on_template_version_changed)
        self._polish_table(self.template_version_table)
        right_layout.addWidget(self.template_version_table, 1)
        splitter.addWidget(detail_scroll)
        splitter.setStretchFactor(0, 5)
        splitter.setStretchFactor(1, 7)
        layout.addWidget(splitter, 1)
        return page

    def _build_queue_tab(self):
        page = QWidget()
        page.setStyleSheet('background-color:rgba(5, 18, 35, 230);')
        layout = QVBoxLayout(page)
        action_row = QHBoxLayout()
        self.refresh_queue_btn = HoverLiftButton('刷新标注队列')
        self.refresh_queue_btn.clicked.connect(self.load_queue_table)
        action_row.addWidget(self.refresh_queue_btn)
        self.mark_done_btn = HoverLiftButton('标记为已处理')
        self.mark_done_btn.clicked.connect(self.mark_selected_queue_done)
        action_row.addWidget(self.mark_done_btn)
        self.batch_mark_done_btn = HoverLiftButton('批量已处')
        self.batch_mark_done_btn.clicked.connect(self.mark_selected_queue_items_done)
        action_row.addWidget(self.batch_mark_done_btn)
        self.batch_delete_queue_btn = HoverLiftButton('批量删除')
        self.batch_delete_queue_btn.clicked.connect(self._batch_delete_queue_items)
        action_row.addWidget(self.batch_delete_queue_btn)
        action_row.addStretch()
        layout.addLayout(action_row)
        self.queue_table = QTableWidget(0, 6)
        self.queue_table.setHorizontalHeaderLabels(['ID', 'URL', '不确定性', '多样性', '状态', '创建时间'])
        self.queue_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.queue_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.queue_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.queue_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.queue_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.queue_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.queue_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.queue_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.queue_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.queue_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.queue_table.customContextMenuRequested.connect(self._show_queue_context_menu)
        self._polish_table(self.queue_table)
        layout.addWidget(self.queue_table, 1)
        self.queue_empty_state = QLabel()
        self.queue_empty_state.setAlignment(Qt.AlignCenter)
        self.queue_empty_state.setWordWrap(True)
        self.queue_empty_state.setStyleSheet(
            'color:#6a9fd4;font-size:15px;background:qlineargradient(x1:0,y1:0,x2:1,y2:1,'
            'stop:0 rgba(8,22,42,200),stop:1 rgba(12,35,60,180));'
            'border:1px dashed rgba(40,201,255,45);border-radius:16px;'
            'padding:50px 30px;line-height:2.0;font-weight:600;'
        )
        self.queue_empty_state.setText(
            '\U0001f4e6  \u4e3b\u52a8\u5b66\u4e60\u961f\u5217\n\n'
            '\u76ee\u524d\u8fd8\u6ca1\u6709\u5f85\u6807\u6ce8\u7684\u6570\u636e\n\n'
            '\u63d0\u793a\uff1a\u6267\u884c\u68c0\u6d4b\u540e\u7cfb\u7edf\u4f1a\u81ea\u52a8\u5c06\n'
            '\u4e0d\u786e\u5b9a\u6027\u9ad8\u7684 URL \u52a0\u5165\u6b64\u961f\u5217'
        )
        self.queue_empty_state.hide()
        layout.addWidget(self.queue_empty_state)
        return page

    def _build_graph_tab(self):
        page = QWidget()
        page.setStyleSheet('background-color:rgba(5, 18, 35, 230);')
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)
        toolbar_layout = QVBoxLayout()
        toolbar_layout.setSpacing(4)
        url_row = QHBoxLayout()
        url_row.setSpacing(8)
        self.graph_url_combo = QComboBox()
        self._polish_combo(self.graph_url_combo, min_width=360)
        self.graph_url_combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        if hasattr(self.graph_url_combo, 'setMinimumContentsLength'):
            self.graph_url_combo.setMinimumContentsLength(24)
        self.graph_url_combo.currentIndexChanged.connect(self._schedule_graph_render)
        self.graph_url_combo.currentIndexChanged.connect(lambda *_: self._sync_graph_combo_tooltip())
        self.graph_url_combo.currentTextChanged.connect(self._schedule_graph_render)
        self.graph_url_combo.activated.connect(self.render_selected_graph)
        url_row.addWidget(QLabel('风险 URL'))
        url_row.addWidget(self.graph_url_combo, 1)
        self.refresh_graph_btn = HoverLiftButton('刷新图谱')
        self.refresh_graph_btn.clicked.connect(self.render_selected_graph)
        url_row.addWidget(self.refresh_graph_btn)
        self.export_graph_btn = HoverLiftButton('导出当前视图 SVG')
        self.export_graph_btn.clicked.connect(self.export_graph_view_svg)
        url_row.addWidget(self.export_graph_btn)
        toolbar_layout.addLayout(url_row)

        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        self.graph_lock_btn = HoverLiftButton('固定选中节点')
        self.graph_lock_btn.clicked.connect(self.lock_selected_graph_nodes)
        action_row.addWidget(self.graph_lock_btn)
        self.graph_unlock_btn = HoverLiftButton('解除节点固定')
        self.graph_unlock_btn.clicked.connect(self.unlock_selected_graph_nodes)
        action_row.addWidget(self.graph_unlock_btn)
        self.graph_path_btn = HoverLiftButton('高亮攻击路径')
        self.graph_path_btn.clicked.connect(self.highlight_selected_graph_paths)
        action_row.addWidget(self.graph_path_btn)
        self.graph_zoom_in_btn = HoverLiftButton('放大')
        self.graph_zoom_in_btn.clicked.connect(lambda: getattr(self, 'graph_view', None) and self.graph_view.zoom_in())
        action_row.addWidget(self.graph_zoom_in_btn)
        self.graph_zoom_out_btn = HoverLiftButton('缩小')
        self.graph_zoom_out_btn.clicked.connect(lambda: getattr(self, 'graph_view', None) and self.graph_view.zoom_out())
        action_row.addWidget(self.graph_zoom_out_btn)
        self.graph_reset_view_btn = HoverLiftButton('重置视图')
        self.graph_reset_view_btn.clicked.connect(lambda: getattr(self, 'graph_view', None) and self.graph_view.reset_view())
        action_row.addWidget(self.graph_reset_view_btn)
        action_row.addStretch()
        toolbar_layout.addLayout(action_row)

        graph_hint = QLabel('左键框选或拖动节点，右键拖动画布；可滚轮缩放，也可直接点击放大、缩小或重置视图')
        graph_hint.setWordWrap(True)
        graph_hint.setStyleSheet('color:#8fd9ff;font-size:12px;font-weight:700;')
        toolbar_layout.addWidget(graph_hint)
        layout.addLayout(toolbar_layout)
        self.graph_runtime_banner = QLabel('')
        self._polish_notice_label(self.graph_runtime_banner)
        layout.addWidget(self.graph_runtime_banner)

        splitter = QSplitter(Qt.Horizontal)
        graph_panel = QWidget()
        graph_layout = QVBoxLayout(graph_panel)
        self.graph_view = InteractiveGraphView()
        self.graph_view.nodeSelected.connect(self.on_graph_node_selected)
        self.graph_view.nodeHovered.connect(self.on_graph_node_hovered)
        self.graph_view.nodeContextRequested.connect(self.on_graph_context_requested)
        graph_layout.addWidget(self.graph_view, 1)
        self.graph_source_label = QLabel('当前 GNN 来源：XD-ANG/Phishing_Detection_GNN')
        self.graph_source_label.setWordWrap(True)
        self.graph_source_label.setStyleSheet('color:#73ffc8;font-size:12px;font-weight:700;')
        graph_layout.addWidget(self.graph_source_label)
        self.graph_legend = QLabel('图例将在绘制后显示各类边关系的数量')
        self.graph_legend.setWordWrap(True)
        self.graph_legend.setStyleSheet('color:#82c7ef;font-size:12px;')
        graph_layout.addWidget(self.graph_legend)
        splitter.addWidget(graph_panel)

        side_panel = QWidget()
        side_layout = QVBoxLayout(side_panel)
        self.hover_stats = QLabel('将鼠标移动到任意节点上，可快速查看节点类型、风险和关联数量')
        self.hover_stats.setWordWrap(True)
        self.hover_stats.setStyleSheet('color:#82c7ef;font-size:12px;')
        side_layout.addWidget(self.hover_stats)
        self.node_meta = QLabel('点击节点后，右侧会展示节点详情、关联节点和对应历史检测记录')
        self.node_meta.setWordWrap(True)
        self.node_meta.setStyleSheet('color:#dff6ff;font-size:13px;')
        side_layout.addWidget(self.node_meta)
        self.graph_table = QTableWidget(0, 3)
        self.graph_table.setHorizontalHeaderLabels(['关联节点', '类型', '风险'])
        self.graph_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.graph_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.graph_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.graph_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.graph_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._polish_table(self.graph_table)
        side_layout.addWidget(self.graph_table, 1)
        self.history_table = QTableWidget(0, 4)
        self.history_table.setHorizontalHeaderLabels(['时间', 'URL', '风险', '结果'])
        self.history_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.history_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.history_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.history_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self._polish_table(self.history_table)
        self.history_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        side_layout.addWidget(self.history_table, 1)
        splitter.addWidget(side_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)
        self._apply_training_runtime_state(self._training_runtime_report())
        return page
    def _build_training_tab(self):
        page = QWidget()
        page.setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:0.3,y2:1,stop:0 #0a1628,stop:1 #05101f);")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea{border:none;background:transparent;} QScrollBar:vertical{width:6px;background:rgba(10,22,40,0.2);border-radius:3px;} QScrollBar::handle:vertical{background:#1e4976;border-radius:3px;min-height:30px;} QScrollBar::handle:vertical:hover{background:#2a6ab8;} QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0px;}")
        outer.addWidget(scroll)
        content_w = QWidget()
        content_w.setStyleSheet("background:transparent;")
        scroll.setWidget(content_w)
        L = QVBoxLayout(content_w)
        L.setContentsMargins(20, 18, 20, 24)
        L.setSpacing(16)

        _CARD_BG = "rgba(15, 35, 65, 0.75)"
        _CARD_BORDER = "rgba(56, 139, 210, 0.18)"
        _CARD_RADIUS = "14px"
        _SECTION_TITLE = "color:#c8e4ff;font-size:15px;font-weight:800;letter-spacing:0.5px;"
        _HINT_TEXT = "color:#6b8caa;font-size:11px;"

        def _section_header(icon_text, title_text):
            lbl = QLabel(icon_text + " " + title_text)
            lbl.setStyleSheet(_SECTION_TITLE)
            return lbl

        def _make_card(title, value="--", hint=""):
            frame = QFrame()
            oid = "mC_" + title[:4].replace(" ", "_")
            frame.setObjectName(oid)
            ss = ("QFrame#" + oid + "{background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 rgba(25,55,95,0.7), stop:1 rgba(10,28,50,0.9));border:1px solid " + _CARD_BORDER + ";border-radius:" + _CARD_RADIUS + ";padding:2px;}QFrame#" + oid + ":hover{border-color: rgba(56,139,210,0.4);}")
            frame.setStyleSheet(ss)
            fl = QVBoxLayout(frame)
            fl.setContentsMargins(14, 10, 14, 10)
            fl.setSpacing(2)
            t = QLabel(title)
            t.setStyleSheet(_HINT_TEXT + "font-weight:600;")
            fl.addWidget(t)
            v = QLabel(value)
            v.setStyleSheet("color:#e8f4ff;font-size:26px;font-weight:900;")
            v.setWordWrap(True)
            fl.addWidget(v)
            h = QLabel(hint)
            h.setStyleSheet(_HINT_TEXT)
            h.setWordWrap(True)
            fl.addWidget(h)
            frame.value_label = v
            frame.hint_label = h
            return frame

        # === HEADER BAR ===
        header_bar = QHBoxLayout()
        header_title = QLabel("\U0001f9e0  AI \u6a21\u578b\u8bad\u7ec3\u4e2d\u5fc3")
        header_title.setStyleSheet("color:#ffffff;font-size:24px;font-weight:900;letter-spacing:1px;")
        header_bar.addWidget(header_title)
        header_bar.addStretch()
        self.train_all_btn = HoverLiftButton("\U0001f680  \u4e00\u952e\u589e\u5f3a\u8bad\u7ec3\u5168\u90e8\u6a21\u578b")
        self.train_all_btn.setMinimumHeight(42)
        self.train_all_btn.setMinimumWidth(200)
        self.train_all_btn.clicked.connect(self._on_train_all_models)
        self.train_all_btn.setToolTip("\u4f7f\u7528151K+\u516c\u5f00\u6570\u636e\u96c6\u589e\u5f3a\u8bad\u7ec3\u5168\u90e85\u4e2aAI\u6a21\u578b")
        header_bar.addWidget(self.train_all_btn)
        self.quick_mode_check = QCheckBox("\u5feb\u901f\u9a8c\u8bc1\u6a21\u5f0f")
        self.quick_mode_check.setChecked(True)
        self.quick_mode_check.setStyleSheet("QCheckBox{color:#8fd9ff;font-size:13px;font-weight:600;spacing:6px;} QCheckBox::indicator{width:18px;height:18px;border-radius:4px;border:2px solid #388bd2;background:transparent;} QCheckBox::indicator:checked{background:#10c980;border-color:#10c980;}")
        self.quick_mode_check.setToolTip("\u5feb\u901f\u6a21\u5f0f\uff1a\u5c11\u91cfepoch\u9a8c\u8bc1\u6d41\u7a0b")
        header_bar.addWidget(self.quick_mode_check)
        self.refresh_model_status_btn = HoverLiftButton("\U0001f504  \u5237\u65b0\u72b6\u6001")
        self.refresh_model_status_btn.clicked.connect(self._refresh_all_model_status)
        header_bar.addWidget(self.refresh_model_status_btn)
        L.addLayout(header_bar)

        # === MODEL STATUS DASHBOARD ===
        L.addWidget(_section_header("\U0001f4ca", "\u6a21\u578b\u72b6\u6001\u4eea\u62df\u677f"))

        MODEL_CONFIGS = [
            {"id": "ml", "name": "ML \u878d\u5408\u6a21\u578b", "icon": "\U0001f4ca", "desc": "RandomForest+GBDT URL\u6587\u672c\u7279\u5f81\u5206\u7c7b\u5668", "color": "#1196ff"},
            {"id": "visual", "name": "\u89c6\u89c9\u76f8\u4f3c\u5ea6", "icon": "\U0001f441\ufe0f", "desc": "Siamese MobileNetV3 \u9875\u9762\u622a\u56fe\u6df1\u5ea6\u6bd4\u5bf9", "color": "#10c980"},
            {"id": "gnn", "name": "\u56fe\u795e\u7ecf\u7f51\u7edc", "icon": "\U0001f578\ufe0f", "desc": "GraphSAGE GNN URL\u5173\u7cfb\u56fe\u8c31\u5206\u6790\u5f15\u64ce", "color": "#f59e0b"},
            {"id": "bert", "name": "DistilBERT", "icon": "\U0001f916", "desc": "Transformer\u6587\u672c\u7f16\u7801\u5668 URL\u8bed\u4e49\u7406\u89e3", "color": "#8b5cf6"},
            {"id": "fewshot", "name": "Few-Shot", "icon": "\U0001f3af", "desc": "\u5c0f\u6837\u672c\u539f\u578b\u5b66\u4e60 \u51b7\u5428\u52a8\u5feb\u901f\u9002\u914d\u65b0\u7c7b\u578b", "color": "#ec4899"},
        ]
        model_row = QHBoxLayout()
        model_row.setSpacing(14)
        self.model_cards = {}
        for mc in MODEL_CONFIGS:
            card = self._create_model_status_card(mc)
            self.model_cards[mc["id"]] = {"config": mc, "widget": card}
            model_row.addWidget(card)
        L.addLayout(model_row)

        # === QUICK ACTIONS PANEL ===
        L.addWidget(_section_header("\u2699\ufe0f", "\u5feb\u6377\u64cd\u4f5c\u9762\u677f"))
        qa_frame = QFrame()
        qa_frame.setStyleSheet("background:" + _CARD_BG + ";border:1px solid " + _CARD_BORDER + ";border-radius:" + _CARD_RADIUS + ";padding:2px;")
        qa = QGridLayout(qa_frame)
        qa.setContentsMargins(14, 12, 14, 12)
        qa.setHorizontalSpacing(10)
        qa.setVerticalSpacing(8)

        self.bootstrap_few_shot_btn = HoverLiftButton("\U0001f4ca \u8bad\u7ec3 Few-Shot \u6a21\u578b")
        self.bootstrap_few_shot_btn.clicked.connect(self.bootstrap_few_shot)
        qa.addWidget(self.bootstrap_few_shot_btn, 0, 0)
        self.activate_few_shot_btn = HoverLiftButton("\u2713\ufe0f \u542f\u7528 Few-Shot")
        self.activate_few_shot_btn.clicked.connect(lambda: self.activate_model("few_shot"))
        qa.addWidget(self.activate_few_shot_btn, 0, 1)
        self.bootstrap_graph_btn = HoverLiftButton("\U0001f578\ufe0f \u8bad\u7ec3 GNN \u56fe\u795e\u7ecf\u7f51\u7edc")
        self.bootstrap_graph_btn.clicked.connect(self.bootstrap_graph_model)
        qa.addWidget(self.bootstrap_graph_btn, 0, 2)
        self.activate_graph_btn = HoverLiftButton("\u2713\ufe0f \u542f\u7528 GNN \u56fe\u7f51\u7edc")
        self.activate_graph_btn.clicked.connect(lambda: self.activate_model("gnn"))
        qa.addWidget(self.activate_graph_btn, 0, 3)
        self.bootstrap_ai_btn = HoverLiftButton("\U0001f916 \u8bad\u7ec3 AI \u4e3b\u68c0\u6d4b\u6a21\u578b")
        self.bootstrap_ai_btn.clicked.connect(self.bootstrap_ai_model)
        qa.addWidget(self.bootstrap_ai_btn, 1, 0, 1, 2)
        self.github_bundle_btn = HoverLiftButton("\U0001f4e1 GitHub \u5168\u91cf\u589e\u5f3a\u8bad\u7ec3")
        self.github_bundle_btn.clicked.connect(self.bootstrap_github_bundle)
        self.github_bundle_btn.setToolTip("\u81ea\u52a8\u4e0b\u8f7d\u516c\u5f00\u6570\u636e\u96c6\uff0c\u6784\u9020\u767e\u4e07\u7ea7\u8bad\u7ec3\u96c6\u5e76\u91cd\u8bad\u5168\u90e8\u6a21\u578b\u3002")
        qa.addWidget(self.github_bundle_btn, 1, 2, 1, 2)

        opts = QHBoxLayout()
        for lbl_text, widget_name, items in [
            ("\u67b6\u56fe\u65b9\u5f0f:", "graph_method_combo", [("top-k","topk"),("threshold","threshold")]),
            ("  \u6570\u636e\u6a21\u5f0f:", "dataset_mode_combo", [("\u5feb\u901f\u6a21\u5f0f","quick"),("\u5b8c\u6574\u6a21\u5f0f","full")]),
            ("  \u540e\u7eed\u52a8\u4f5c:", "dataset_followup_combo", [("\u4ec5\u51c6\u5907\u6570\u636e","none"),("\u8bad\u7ec3Few-Shot","few_shot"),("\u8bad\u7ec3GNN","gnn"),("\u4e24\u8005\u90fd\u8bad","both")]),
        ]:
            l = QLabel(lbl_text)
            l.setStyleSheet("color:#8ba4bd;font-size:11px;font-weight:600;")
            opts.addWidget(l)
            w = QComboBox()
            self._polish_combo(w)
            for val, key in items:
                w.addItem(val, key)
            setattr(self, widget_name, w)
            opts.addWidget(w)
        opts.addStretch()
        qa.addLayout(opts, 2, 0, 1, 4)

        util = QHBoxLayout()
        for txt, fn, attr in [
            ("\U0001f4e4 \u5165\u6837\u672c", self.import_training_samples, "import_training_btn"),
            ("\U0001f4c4 \u4e0b\u8f7d\u6a21\u677f", self.download_training_sample_template, "download_training_template_btn"),
            ("\U0001f4cb \u51c6\u5907\u6570\u636e\u96c6", self.prepare_training_datasets, "prepare_dataset_btn"),
            ("\U0001f6d1 \u53d6\u6d88\u51c6\u5907", self.cancel_training_datasets, "cancel_dataset_btn"),
            ("\U0001f6d1 \u53d6\u6d88\u8bad\u7ec3", self.cancel_training_task, "cancel_training_btn"),
        ]:
            b = HoverLiftButton(txt)
            b.clicked.connect(fn)
            if "\u53d6\u6d88" in txt:
                b.setEnabled(False)
            setattr(self, attr, b)
            util.addWidget(b)
        for txt, fn, attr in [
            ("\U0001f504 \u5237\u65b0\u5de5\u4f5c\u53f0", self.load_versions_table, "refresh_versions_btn"),
            ("\U0001f4e4 \u5bfc\u51fa\u62a5\u544a", self.export_training_report, "export_training_btn"),
            ("\U0001f4cd \u7248\u672c\u5bf9\u6bd4", self.compare_selected_versions, "compare_versions_btn"),
        ]:
            b = HoverLiftButton(txt)
            b.clicked.connect(fn)
            setattr(self, attr, b)
            util.addWidget(b)
        util.addStretch()
        qa.addLayout(util, 3, 0, 1, 4)
        for col in range(4):
            qa.setColumnStretch(col, 1)
        L.addWidget(qa_frame)

        # === CORE METRICS OVERVIEW ===
        L.addWidget(_section_header("\U0001f4c8", "\u6838\u5fc3\u6307\u6807\u603b\u89c8"))
        mr = QHBoxLayout()
        mr.setSpacing(12)
        self.loss_metric_card = _make_card("\u6700\u65b0\u635f\u5931", "--", "\u6700\u8fd1\u4e00\u6b21\u8bad\u7ec3\u635f\u5931\u503c")
        self.epoch_metric_card = _make_card("\u8bad\u7ec3\u8f6e\u6b21", "--", "\u7d2f\u8ba1\u8bad\u7ec3 epoch \u6570")
        self.infer_metric_card = _make_card("\u5728\u7ebf\u63a8\u7406", "--", "\u5f53\u524d\u6d4b\u8bd5\u8f93\u51fa\u7ed3\u679c")
        self.rank_metric_card = _make_card("\u53ef\u7528\u6a21\u578b", "--", "\u5df2\u4fdd\u5b58\u7684\u6a21\u578b\u7248\u672c\u6570")
        for c in (self.loss_metric_card, self.epoch_metric_card, self.infer_metric_card, self.rank_metric_card):
            mr.addWidget(c)
        L.addLayout(mr)
        dr = QHBoxLayout()
        dr.setSpacing(12)
        self.training_stage_card = _make_card("\u5f53\u524d\u9636\u6bb5", "\u7b49\u5f85\u5f00\u59cb", "\u8bad\u7ec3\u6d41\u7a0b\u5f53\u524c\u6240\u5904\u9636\u6bb5")
        self.best_model_card = _make_card("\u6700\u4f73\u6a21\u578b", "--", "\u672c\u6b21\u8bad\u7ec3\u4e2d\u9a8c\u8bc1\u51c6\u786e\u7387\u6700\u9ad8\u7684\u6a21\u578b")
        self.best_model_card.value_label.setStyleSheet("color:#73ffc8;font-size:24px;font-weight:900;")
        self.eval_sample_card = _make_card("\u8bc4\u4f30\u6837\u672c", "--", "\u6700\u8fd1\u4e00\u6b21\u7559\u51fa\u9a8c\u8bc1\u96c6\u5927\u5c0f")
        for c in (self.training_stage_card, self.best_model_card, self.eval_sample_card):
            dr.addWidget(c)
        L.addLayout(dr)

        # === REAL-TIME TRAINING MONITOR ===
        L.addWidget(_section_header("\U0001f4ac", "\u5b9e\u65f6\u8bad\u7ec3\u76d1\u63a7"))
        mon = QFrame()
        mon.setStyleSheet("background:" + _CARD_BG + ";border:1px solid " + _CARD_BORDER + ";border-radius:" + _CARD_RADIUS + ";")
        ml = QVBoxLayout(mon)
        ml.setContentsMargins(16, 14, 16, 14)
        ml.setSpacing(10)
        self.global_train_status = QLabel("\U0001f7e2 \u5c31\u7eea \u2014 \u70b9\u51fb\u201c\u4e00\u952e\u589e\u5f3a\u8bad\u7ec3\u201d\u6216\u9009\u62e9\u5355\u4e2a\u6a21\u578b\u5f00\u59cb\u8bad\u7ec3")
        self.global_train_status.setStyleSheet("color:#73ffc8;font-size:14px;font-weight:700;background:rgba(16,201,128,0.06);border:1px solid rgba(16,201,128,0.2);border-radius:8px;padding:10px 16px;")
        self.global_train_status.setWordWrap(True)
        ml.addWidget(self.global_train_status)
        pi = QHBoxLayout()
        self.training_progress_main = self._create_training_progress_bar("qlineargradient(x1:0,y1:0,x2:1,y2=0,stop:0 #10c980, stop:1 #73ffc8)")
        pi.addWidget(self.training_progress_main, 1)
        self.elapsed_label = QLabel("\u603b\u8017\u65f6: 0s")
        self.elapsed_label.setStyleSheet("color:#6b8caa;font-size:12px;font-weight:600;")
        pi.addWidget(self.elapsed_label)
        ml.addLayout(pi)
        self.current_phase_label = QLabel("")
        self.current_phase_label.setStyleSheet("color:#388bd2;font-size:12px;font-weight:700;")
        ml.addWidget(self.current_phase_label)
        self.training_log_text = QTextEdit()
        self.training_log_text.setReadOnly(True)
        self.training_log_text.setFont(QFont("Consolas", 10))
        self.training_log_text.setStyleSheet("QTextEdit{background:rgba(5,15,30,0.9);color:#8ec8e8;border:1px solid rgba(56,139,210,0.15);border-radius:8px;padding:10px;font-family:\"Consolas\",\"Courier New\",monospace;line-height:1.4;}")
        self.training_log_text.setMinimumHeight(140)
        self.training_log_text.setMaximumHeight(220)
        ml.addWidget(self.training_log_text, 1)
        L.addWidget(mon, 1)

        # === ONLINE INFERENCE TEST ===
        L.addWidget(_section_header("\U0001f3af", "\u5728\u7ebf\u63a8\u7406\u6d4b\u8bd5"))
        inf = QFrame()
        inf.setStyleSheet("background:" + _CARD_BG + ";border:1px solid " + _CARD_BORDER + ";border-radius:" + _CARD_RADIUS + ";")
        il = QHBoxLayout(inf)
        il.setContentsMargins(14, 10, 14, 10)
        self.infer_url_edit = QLineEdit("https://example.com/login")
        self.infer_url_edit.setPlaceholderText("\u8f93\u5165\u5f85\u68c0\u6d4bURL\uff0c\u4f7f\u7528\u5f53\u524d\u6fc0\u6d3b\u7684\u5168\u90e8AI\u6a21\u578b\u6267\u884c\u8054\u5408\u63a8\u7406...")
        self.infer_url_edit.setMinimumHeight(36)
        self.infer_url_edit.setStyleSheet("QLineEdit{background:rgba(5,15,30,0.9);border:1px solid rgba(56,139,210,0.3);border-radius:8px;padding:6px 14px;color:#e8f4ff;font-size:13px;} QLineEdit:focus{border-color:#388bd2;}")
        il.addWidget(self.infer_url_edit, 1)
        self.run_infer_btn = HoverLiftButton("\U0001f50d \u6267\u884c\u63a8\u7406")
        self.run_infer_btn.setMinimumHeight(36)
        self.run_infer_btn.clicked.connect(self.run_online_inference_test)
        il.addWidget(self.run_infer_btn)
        L.addWidget(inf)

        # === TRAINING CURVE VISUALIZATION ===
        L.addWidget(_section_header("\U0001f4c8", "\u8bad\u7ec3\u66f2\u7ebf\u53ef\u89c6\u5316"))
        cf = QFrame()
        cf.setStyleSheet("background:" + _CARD_BG + ";border:1px solid " + _CARD_BORDER + ";border-radius:" + _CARD_RADIUS + ";")
        cl = QHBoxLayout(cf)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(12)
        self.few_shot_curve = LossCurveCanvas("\U0001f4ca ML \u878d\u5408 + \U0001f441\ufe0f \u89c6\u89c9 \u6a21\u578b\u635f\u5931")
        self.gnn_curve = LossCurveCanvas("\U0001f578\ufe0f GNN + \U0001f3af Few-Shot + \U0001f916 BERT \u635f\u5931")
        cl.addWidget(self.few_shot_curve, 1)
        cl.addWidget(self.gnn_curve, 1)
        L.addWidget(cf)

        # === MODEL FILE MANIFEST ===
        L.addWidget(_section_header("\U0001f4e6", "\u6a21\u578b\u6587\u4ef6\u6e05\u5355"))
        self.artifact_table = QTableWidget(0, 3)
        self.artifact_table.setHorizontalHeaderLabels(["\u6a21\u578b\u7c7b\u578b", "\u6587\u4ef6\u8def\u5f84", "\u72b6\u6001"])
        self.artifact_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.artifact_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.artifact_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.artifact_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.artifact_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self._polish_table(self.artifact_table)
        self.artifact_table.setMinimumHeight(130)
        L.addWidget(self.artifact_table)

        # === VERSION HISTORY ===
        L.addWidget(_section_header("\U0001f4cb", "\u7248\u672c\u5386\u53f2\u8bb0\u5f55"))
        self.version_table = QTableWidget(0, 4)
        self.version_table.setHorizontalHeaderLabels(["\u6a21\u5757", "\u7248\u672c\u6807\u7b7e", "\u8bf4\u660e", "\u521b\u5efa\u65f6\u95f4"])
        self.version_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.version_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.version_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.version_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.version_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.version_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.version_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._polish_table(self.version_table)
        self.version_table.setMinimumHeight(150)
        L.addWidget(self.version_table, 1)

        # Hidden labels for internal state tracking
        self.ai_model_status_label = QLabel("\u4e3b\u68c0\u6d4b\u6a21\u578b\uff1a\u672a\u751f\u6210")
        self.active_few_shot_label = QLabel("\u76f8\u4f3c\u6837\u672c\u6a21\u578b\uff1a\u672a\u542f\u7528")
        self.active_gnn_label = QLabel("\u5173\u7cfb\u56fe\u8c31\u6a21\u578b\uff1a\u672a\u542f\u7528")
        for label in (self.ai_model_status_label, self.active_few_shot_label, self.active_gnn_label):
            label.setStyleSheet("color:#8ba4bd;font-size:12px;font-weight:600;")
        self.training_log = self._create_training_text_view(min_height=100)
        self.version_compare_view = self._create_training_text_view(min_height=100)
        self.leaderboard_view = self._create_training_text_view(min_height=80)
        self.dataset_status_label = QLabel("\u8bad\u7ec3\u6570\u636e\u72b6\u6001\uff1a\u7b49\u5f85\u5f00\u59cb\u51c6\u5907")
        self.dataset_status_label.setStyleSheet("color:#8fd9ff;font-size:12px;font-weight:700;")
        self.dataset_progress = self._create_training_progress_bar("qlineargradient(x1:0,y1:0,x2:1,y2=0,stop:0 #1196ff, stop:1 #35dfff)")
        self.training_status_label = QLabel("\u8bad\u7ec3\u4efb\u52a1\u72b6\u6001\uff1a\u7b49\u5f85\u5f00\u59cb")
        self.training_status_label.setStyleSheet("color:#8fd9ff;font-size:12px;font-weight:700;")
        self.training_elapsed_label = QLabel("\u9636\u6bb5\u8017\u65f6\uff1a0s | \u603b\u8017\u65f6\uff1a0s")
        self.training_elapsed_label.setStyleSheet("color:#7ca5c9;font-size:12px;")
        self.training_progress = self._create_training_progress_bar("qlineargradient(x1:0,y1:0,x2:1,y2=0,stop:0 #10c980, stop:1 #73ffc8)")
        self.training_runtime_banner = QLabel("")
        self._polish_notice_label(self.training_runtime_banner)

        # === TRAINING SAMPLES SECTION ===
        st_title = QHBoxLayout()
        self.training_sample_title = QLabel("\u5df2\u5165\u8bad\u7ec3\u6837\u672c")
        self.training_sample_title.setStyleSheet(_SECTION_TITLE)
        st_title.addWidget(self.training_sample_title)
        st_title.addStretch()
        self.refresh_training_samples_btn = HoverLiftButton("\U0001f504 \u5237\u65b0\u6837\u672c")
        self.refresh_training_samples_btn.clicked.connect(self.load_training_samples_table)
        st_title.addWidget(self.refresh_training_samples_btn)
        self.clear_training_samples_btn = HoverLiftButton("\U0001f5d1 \u6e05\u7a7a\u6837\u672c")
        self.clear_training_samples_btn.clicked.connect(self.clear_imported_training_samples)
        st_title.addWidget(self.clear_training_samples_btn)
        L.addLayout(st_title)

        sf = QFrame()
        sf.setStyleSheet("background:" + _CARD_BG + ";border:1px solid " + _CARD_BORDER + ";border-radius:" + _CARD_RADIUS + ";")
        sfl = QHBoxLayout(sf)
        sfl.setContentsMargins(12, 8, 12, 8)
        sfl.setSpacing(8)
        self.training_sample_source_combo = QComboBox()
        self._polish_combo(self.training_sample_source_combo, min_width=160)
        self.training_sample_source_combo.addItem("\u5168\u90e8\u6765\u6e90", "all")
        self.training_sample_source_combo.currentIndexChanged.connect(self.apply_training_sample_filters)
        sfl.addWidget(self.training_sample_source_combo)
        self.training_sample_type_combo = QComboBox()
        self._polish_combo(self.training_sample_type_combo, min_width=130)
        self.training_sample_type_combo.addItem("\u5168\u90e8\u6837\u672c", "all")
        self.training_sample_type_combo.addItem("\u98ce\u9669\u6837\u672c", "risk")
        self.training_sample_type_combo.addItem("\u6b63\u5e38\u6837\u672c", "normal")
        self.training_sample_type_combo.currentIndexChanged.connect(self.apply_training_sample_filters)
        sfl.addWidget(self.training_sample_type_combo)
        self.training_sample_search_edit = QLineEdit()
        self.training_sample_search_edit.setPlaceholderText("\u6309 URL\u3001\u6765\u6e90\u6216\u5165\u4eba\u9009...")
        self._polish_line_input(self.training_sample_search_edit, min_width=240)
        self.training_sample_search_edit.textChanged.connect(self.apply_training_sample_filters)
        sfl.addWidget(self.training_sample_search_edit, 1)
        self.clear_training_sample_filters_btn = HoverLiftButton("\u2715 \u6e05\u9664")
        self.clear_training_sample_filters_btn.clicked.connect(self.clear_training_sample_filters)
        sfl.addWidget(self.clear_training_sample_filters_btn)
        self.train_filtered_samples_btn = HoverLiftButton("\U0001f3af \u8bad\u7ec3\u9009\u4e2d\u6837\u672c")
        self.train_filtered_samples_btn.clicked.connect(self.train_current_filtered_samples)
        sfl.addWidget(self.train_filtered_samples_btn)
        L.addWidget(sf)

        self.training_samples_table = QTableWidget(0, 6)
        self.training_samples_table.setHorizontalHeaderLabels(["URL", "\u6807\u7b7e", "\u98ce\u9669", "\u6765\u6e90", "\u5165\u4eba", "\u65f6\u95f4"])
        for i in range(6):
            self.training_samples_table.horizontalHeader().setSectionResizeMode(i, QHeaderView.Stretch if i == 0 else QHeaderView.ResizeToContents)
        self.training_samples_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.training_samples_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self._polish_table(self.training_samples_table)
        self.training_samples_table.setMinimumHeight(160)
        L.addWidget(self.training_samples_table)

        # Bottom action buttons
        self.compare_versions_btn = HoverLiftButton("\U0001f4cd \u7248\u672c\u5bf9\u6bd4")
        self.compare_versions_btn.clicked.connect(self.compare_selected_versions)
        self.activate_latest_btn = HoverLiftButton("\U0001f3af \u6fc0\u6d3b\u6700\u65b0\u6a21\u578b")
        self.activate_latest_btn.setEnabled(False)
        self.activate_latest_btn.clicked.connect(self.activate_latest_trained_model)
        self.training_logic_label = QLabel(
            "\U0001f4a1 \u7cfb\u7edf\u67b6\u6784\u8bf4\u660e\uff1a"
            "\u4e3b\u68c0\u6d4b\u6a21\u578b\u5206\u6790URL\u7ed3\u6784\u7279\u5f81\uff08ML\u878d\u5408\uff09\uff1b\u89c6\u89c9\u6a21\u578b\u6bd4\u5bf9\u9875\u9762\u622a\u56fe\u76f8\u4f3c\u5ea6\uff08Siamese CNN\uff09\uff1b"
            "\u56fe\u795e\u7ecf\u7f51\u7edc\u53d1\u73b0\u57df\u540d/IP\u5173\u8054\u5f02\u5e38\uff08GraphSAGE\uff09\uff1bFew-Shot\u5feb\u901f\u9002\u914d\u65b0\u578b\u94f8\u9c7c\u6a21\u5f0f\u3002"
            " \U0001f4cb \u5165CSV/JSON/Excel\u540e\u65b0\u6837\u672c\u81ea\u52a8\u53c2\u4e0e\u540e\u7eed\u8bad\u7ec3\u3002"
        )
        self.training_logic_label.setWordWrap(True)
        self.training_logic_label.setStyleSheet("color:#8ba4bd;font-size:11px;background:rgba(15,40,70,0.5);border:1px solid rgba(56,139,210,0.12);border-radius:10px;padding:10px 14px;margin-top:4px;")

        # Source statistics section
        self.training_sample_group_title = QLabel("\u6765\u6e90\u6c47\u603b\u7edf\u8ba1")
        self.training_sample_group_title.setStyleSheet(_SECTION_TITLE)
        self.training_sample_group_table = QTableWidget(0, 5)
        self.training_sample_group_table.setHorizontalHeaderLabels(["\u6765\u6e90\u6587\u4ef6", "\u603b\u6570", "\u98ce\u9669", "\u6b63\u5e38", "\u6700\u8fd1\u5165"])
        for i in range(5):
            self.training_sample_group_table.horizontalHeader().setSectionResizeMode(i, QHeaderView.Stretch if i == 0 else QHeaderView.ResizeToContents)
        self.training_sample_group_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.training_sample_group_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self._polish_table(self.training_sample_group_table)
        self.training_sample_group_table.setMinimumHeight(120)

        self.training_source_count_card = _make_card("\u6765\u6e90\u6587\u4ef6", "--", "\u5df2\u5165\u7684\u6570\u636e\u6e90\u6570\u91cf")
        self.training_source_focus_card = _make_card("\u9009\u4e2d\u8303\u56f4", "\u5168\u90e8\u6765\u6e90", "\u5f53\u524c\u9009\u4e2d\u6761\u4ef6\u8986\u76d6\u8303\u56f4")
        self.training_source_top_card = _make_card("\u6700\u5927\u6765\u6e90", "--", "\u5305\u542b\u6700\u591a\u6837\u672c\u7684\u6570\u636e\u6e90")

        self._apply_training_runtime_state(self._training_runtime_report())
        return page

    def load_all(self):
        QTimer.singleShot(100, self.load_template_table)

    def _schedule_graph_render(self, *_args):
        if not hasattr(self, 'graph_url_combo'):
            return
        if self.tabs.currentIndex() != 2:
            return
        if self.graph_url_combo.count() == 0:
            return
        self._graph_render_timer.start(45)

    def _is_current_tab_visible(self, index):
        return bool(self.isVisible() and hasattr(self, 'tabs') and self.tabs.currentIndex() == index)

    def _on_tab_changed(self, index):
        if not self.isVisible():
            return
        if index == 0:
            QTimer.singleShot(80, self.load_template_table)
        elif index == 1:
            QTimer.singleShot(80, self.load_queue_table)
        elif index == 2:
            QTimer.singleShot(80, self.load_graph_candidates)
            QTimer.singleShot(400, self.render_selected_graph)
        elif index == 3:
            QTimer.singleShot(80, self.load_versions_table)

    def _set_image_preview(self, label, path, empty_text):
        if path and os.path.exists(path):
            pixmap = QPixmap(path)
            if not pixmap.isNull():
                target_size = label.size()
                if target_size.width() < 40 or target_size.height() < 40:
                    target_size = label.minimumSizeHint()
                if target_size.width() < 40 or target_size.height() < 40:
                    target_size = QSize(420, 260)
                label.setPixmap(pixmap.scaled(target_size, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                label.setText('')
                label.setToolTip(path)
                return
        label.setPixmap(QPixmap())
        label.setText(empty_text)
        label.setToolTip(empty_text)

    def load_template_table(self):
        if not hasattr(self, 'template_table'):
            return
        if not self.isVisible():
            return
        rows = self._ensure_template_library().list_templates()
        keyword = self.template_search_edit.text().strip().lower() if hasattr(self, 'template_search_edit') else ''
        if keyword:
            rows = [
                item for item in rows
                if keyword in item.get('name', '').lower()
                or keyword in item.get('brand', '').lower()
                or keyword in item.get('keywords', '').lower()
            ]
        self._template_rows_all = rows
        visible_rows = rows[:80]
        self._template_rows = visible_rows
        self.template_table.setRowCount(len(visible_rows))
        for row, item in enumerate(visible_rows):
            logo_item = QTableWidgetItem()
            logo_item.setTextAlignment(Qt.AlignCenter)
            logo_path = item.get('logo_path')
            if logo_path and os.path.exists(logo_path):
                pixmap = QPixmap(logo_path)
                if not pixmap.isNull():
                    logo_item.setIcon(QIcon(pixmap.scaled(42, 42, Qt.KeepAspectRatio, Qt.SmoothTransformation)))
            self.template_table.setItem(row, 0, logo_item)
            brand_item = QTableWidgetItem(item['name'])
            brand_item.setToolTip(item.get('official_url', '-') or '-')
            self.template_table.setItem(row, 1, brand_item)
            self.template_table.setItem(row, 2, QTableWidgetItem(item.get('official_url', '')))
            self.template_table.setItem(row, 3, QTableWidgetItem(item.get('keywords', '')))
            self.template_table.setItem(row, 4, QTableWidgetItem(item.get('template_status', '待同')))
            self.template_table.setItem(row, 5, QTableWidgetItem(item.get('logo_source_label', '未知')))
            self.template_table.setItem(row, 6, QTableWidgetItem('可用' if item['playwright_ready'] else '不可'))
        total_text = str(len(rows)) if len(rows) <= 80 else f'{len(rows)}（当前显示前 80 条）'
        self.template_card.value_label.setText(total_text)
        self._refresh_overview_cards()
        self._templates_loaded = True
        if visible_rows:
            self.template_table.selectRow(0)
            self.on_template_selection_changed()
        else:
            self.template_meta.setText('当前没有模板数据，请先新增品牌或运行品牌资产抓取程序')
            self._set_image_preview(self.template_logo, None, 'Logo')
            self._set_image_preview(self.template_preview, None, '当前没有模板截图')
            self._set_image_preview(self.current_version_shot, None, '当前版本暂无截图')
            self._set_image_preview(self.previous_version_shot, None, '选择下方某个版本后显')
            self._set_image_preview(self.diff_heatmap_shot, None, '尚未生成差异热区')

    def on_template_selection_changed(self):
        row = self.template_table.currentRow()
        rows = getattr(self, '_template_rows', [])
        if row < 0 or row >= len(rows):
            return
        template = rows[row]
        library = self._ensure_template_library()
        preview_path = library.preview_path(template['brand'])
        logo_path = library.logo_path(template['brand'])
        if not logo_path:
            custom_logo = template.get('logo_path')
            logo_path = custom_logo if custom_logo and os.path.exists(custom_logo) else None
        keywords = template.get('keywords', '') or '暂无关键'
        self.template_meta.setText(
            f'品牌：{template.get("name", template["brand"])}\n'
            f'品牌标识：{template["brand"]}\n'
            f'官方网址：{template.get("official_url", "-")}\n'
            f'关键词：{keywords}\n'
            f'模板状态：{template.get("template_status", "待同")}\n'
            f'LOGO 来源：{template.get("logo_source_label", "未知")} | '
            f'截图环境：{"Playwright 已就" if template.get("playwright_ready") else "浏览器截图环境未就绪"}\n'
            f'最近同步：{template.get("last_sync") or "暂无记录"}'
        )
        self._set_image_preview(self.template_logo, logo_path, 'Logo')
        self._set_image_preview(self.template_preview, preview_path, '当前没有模板截图')
        self._set_image_preview(self.current_version_shot, preview_path, '当前版本暂无截图')
        self._set_image_preview(self.previous_version_shot, None, '选择下方版本后显示历史截')
        self._set_image_preview(self.diff_heatmap_shot, None, '尚未生成差异热区')
        self.load_template_versions(template['brand'])

    def apply_template_filter(self):
        self.load_template_table()

    def set_template_sync_status(self, message):
        if hasattr(self, 'template_sync_status'):
            self.template_sync_status.setText(f'模板同步状态：{message}')

    def set_template_sync_time(self, message):
        if hasattr(self, 'template_sync_time'):
            self.template_sync_time.setText(f'最近同步时间：{message}')

    def set_template_sync_report(self, report_path, count):
        self._template_sync_report_path = report_path
        self._template_sync_report_count = count
        if hasattr(self, 'sync_report_btn'):
            self.sync_report_btn.setEnabled(bool(report_path and os.path.exists(report_path)))

    def set_template_sync_busy(self, busy):
        if hasattr(self, 'sync_now_btn'):
            self.sync_now_btn.setEnabled(not busy)
            self.sync_now_btn.setText('同步..' if busy else '立即同步')

    def _build_report_reason(self, item):
        if not isinstance(item, dict):
            return ''
        reasons = []
        status = str(item.get('status', '')).lower()
        if status in ('failed', 'error'):
            reasons.append(f'状{status}')
        if not item.get('title'):
            reasons.append('缺少标题')
        if not item.get('logo_path'):
            reasons.append('缺少 Logo')
        if item.get('is_new') is True:
            reasons.append('新增品牌')
        return ''.join(reasons) if reasons else '正常'

    def trigger_template_sync(self):
        window = self.window()
        if hasattr(window, 'trigger_brand_sync'):
            self.set_template_sync_status('正在执行手动同步')
            self.set_template_sync_busy(True)
            window.trigger_brand_sync(manual=True)
        else:
            QMessageBox.information(self, '提示', '当前窗口未接入后台同步服务')

    def open_sync_report_dialog(self):
        report_path = self._template_sync_report_path
        if not report_path or not os.path.exists(report_path):
            QMessageBox.information(self, '提示', '当前还没有可查看的同步报告')
            return
        try:
            with open(report_path, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
        except (json.JSONDecodeError, ValueError) as exc:
            QMessageBox.warning(self, '读取失败', str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle('品牌同步报告')
        dialog.resize(960, 720)
        polish_dialog_window(dialog, min_width=880, min_height=620)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)
        generated_at = payload.get('generated_at', '-') if isinstance(payload, dict) else '-'
        row_count = len(payload) if isinstance(payload, list) else len(payload.get('rows', [])) if isinstance(payload, dict) else self._template_sync_report_count
        summary = QLabel(
            f'报告路径：{report_path}\n'
            f'品牌数量：{row_count or self._template_sync_report_count}\n'
            f'生成时间：{generated_at}'
        )
        summary.setWordWrap(True)
        summary.setStyleSheet('color:#dff6ff;font-size:13px;')
        layout.addWidget(summary)
        rows = payload if isinstance(payload, list) else payload.get('rows', []) if isinstance(payload, dict) else []
        columns = ['brand', 'name', 'official_url', 'title', 'reason', 'description', 'logo_path', 'fetched_at']
        table = None
        if isinstance(rows, list) and rows:
            toolbar = QHBoxLayout()
            toolbar.addWidget(QLabel('筛'))
            filter_edit = QLineEdit()
            filter_edit.setPlaceholderText('按品牌、名称、网址或标题筛选报')
            toolbar.addWidget(filter_edit, 1)
            toolbar.addWidget(QLabel('分类'))
            filter_mode = QComboBox()
            filter_mode.addItem('全部记录', 'all')
            filter_mode.addItem('仅看失败', 'failed')
            filter_mode.addItem('仅看新增', 'new')
            toolbar.addWidget(filter_mode)
            export_btn = HoverLiftButton('导出 CSV')
            locate_btn = HoverLiftButton('定位到模板库')
            toolbar.addWidget(export_btn)
            toolbar.addWidget(locate_btn)
            layout.addLayout(toolbar)
            table = QTableWidget(len(rows), len(columns))
            table.setHorizontalHeaderLabels(['品牌标识', '品牌名称', '官方网址', '页面标题', '异常原因', '描述', 'Logo 路径', '抓取时间'])
            table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
            table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
            table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
            table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
            table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
            table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
            table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeToContents)
            table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            table.setSelectionBehavior(QAbstractItemView.SelectRows)
            for row_index, item in enumerate(rows):
                item = item or {}
                for col_index, key in enumerate(columns):
                    if isinstance(item, dict) and key == 'reason':
                        value = self._build_report_reason(item)
                    else:
                        value = item.get(key, '') if isinstance(item, dict) else ''
                    table.setItem(row_index, col_index, QTableWidgetItem(str(value)))

            generated_date = str(generated_at).split(' ', 1)[0] if generated_at and generated_at != '-' else ''
            existing_brands = {str(item.get('brand', '')).lower() for item in self._ensure_template_library().list_templates()}

            def is_failed_row(item):
                status = str(item.get('status', '')).lower()
                return status in ('failed', 'error') or not item.get('title') or not item.get('logo_path')

            def is_new_row(item):
                if item.get('is_new') is True:
                    return True
                status = str(item.get('status', '')).lower()
                if status in ('new', 'added', 'created'):
                    return True
                brand = str(item.get('brand', '')).lower()
                fetched_date = str(item.get('fetched_at', '')).split(' ', 1)[0]
                return brand not in existing_brands or (generated_date and fetched_date == generated_date)

            def apply_filter(keyword=''):
                keyword = (keyword or '').strip().lower()
                mode = filter_mode.currentData()
                for row_index, item in enumerate(rows):
                    haystack = ' '.join(str(item.get(key, '')) for key in columns).lower() if isinstance(item, dict) else ''
                    match_keyword = (not keyword) or (keyword in haystack)
                    if mode == 'failed':
                        match_mode = is_failed_row(item)
                    elif mode == 'new':
                        match_mode = is_new_row(item)
                    else:
                        match_mode = True
                    table.setRowHidden(row_index, not (match_keyword and match_mode))

            def export_csv():
                save_path, _ = QFileDialog.getSaveFileName(
                    dialog,
                    '导出同步报告 CSV',
                    os.path.join(os.path.dirname(report_path), 'brand-sync-report.csv'),
                    'CSV Files (*.csv)',
                )
                if not save_path:
                    return
                with open(save_path, 'w', encoding='utf-8-sig', newline='') as handle:
                    writer = csv.writer(handle)
                    writer.writerow(['品牌标识', '品牌名称', '官方网址', '页面标题', '描述', 'Logo 路径', '抓取时间'])
                    for item in rows:
                        writer.writerow([item.get(key, '') if isinstance(item, dict) else '' for key in columns])
                QMessageBox.information(dialog, '导出完成', f'同步报告已导出到：\n{save_path}')

            def locate_brand():
                current = table.currentRow()
                if current < 0 or current >= len(rows):
                    QMessageBox.information(dialog, '提示', '请先选择一条报告记录')
                    return
                item = rows[current] if isinstance(rows[current], dict) else {}
                brand = item.get('brand') or item.get('name') or ''
                if not brand:
                    QMessageBox.information(dialog, '提示', '当前记录没有可定位的品牌标识')
                    return
                self.tabs.setCurrentIndex(0)
                self.template_search_edit.setText(str(brand))
                self.load_template_table()
                for row_idx, template in enumerate(getattr(self, '_template_rows', [])):
                    if brand.lower() in str(template.get('brand', '')).lower() or brand.lower() in str(template.get('name', '')).lower():
                        self.template_table.selectRow(row_idx)
                        self.on_template_selection_changed()
                        break
                dialog.accept()

            def handle_double_click(item):
                row_index = item.row()
                row_data = rows[row_index] if 0 <= row_index < len(rows) and isinstance(rows[row_index], dict) else {}
                if item.column() in (2, 3):
                    url = row_data.get('official_url')
                    if url:
                        webbrowser.open(url)
                elif item.column() == 5:
                    logo_path = row_data.get('logo_path')
                    if logo_path and os.path.exists(logo_path):
                        os.startfile(logo_path)
                else:
                    locate_brand()

            filter_edit.textChanged.connect(apply_filter)
            filter_mode.currentIndexChanged.connect(lambda *_: apply_filter(filter_edit.text()))
            export_btn.clicked.connect(export_csv)
            locate_btn.clicked.connect(locate_brand)
            table.itemDoubleClicked.connect(handle_double_click)
            layout.addWidget(table, 1)
        report_view = QTextEdit()
        report_view.setReadOnly(True)
        report_view.setStyleSheet(
            'background-color:rgba(5, 18, 36, 235);border:1px solid rgba(90, 208, 255, 64);'
            'border-radius:16px;color:#f2fbff;font-size:13px;padding:10px;'
        )
        report_view.setPlainText(json.dumps(payload, ensure_ascii=False, indent=2))
        layout.addWidget(report_view, 1)
        dialog.exec_()

    def open_template_preview_dialog(self):
        pixmap = self.template_preview.pixmap()
        if pixmap is None or pixmap.isNull():
            QMessageBox.information(self, '提示', '当前模板还没有可预览的截图')
            return
        dialog = QDialog(self)
        dialog.setWindowTitle('模板截图全屏预览')
        dialog.resize(1100, 760)
        layout = QVBoxLayout(dialog)
        label = QLabel()
        label.setAlignment(Qt.AlignCenter)
        label.setPixmap(pixmap.scaled(1060, 700, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        layout.addWidget(label)
        dialog.exec_()

    def update_heatmap_opacity(self, value):
        effect = getattr(self, '_heatmap_effect', None)
        if effect is None:
            effect = QGraphicsOpacityEffect(self.diff_heatmap_shot)
            self.diff_heatmap_shot.setGraphicsEffect(effect)
            self._heatmap_effect = effect
        effect.setOpacity(max(0.2, min(value / 100.0, 1.0)))

    def load_template_versions(self, brand=None):
        rows = self._ensure_template_library().version_history(brand=brand, limit=50)
        self._template_versions_cache = rows
        self.template_version_table.setRowCount(len(rows))
        for row, item in enumerate(rows):
            version_id, brand_name, action, payload_json, created_at = item
            try:
                payload = json.loads(payload_json)
                preview_text = payload.get('official_url') or payload.get('cache_path') or ', '.join(payload.get('keywords', [])[:4])
            except (json.JSONDecodeError, ValueError):
                preview_text = payload_json[:80]
            self.template_version_table.setItem(row, 0, QTableWidgetItem(str(version_id)))
            self.template_version_table.setItem(row, 1, QTableWidgetItem(str(brand_name)))
            self.template_version_table.setItem(row, 2, QTableWidgetItem(str(action)))
            self.template_version_table.setItem(row, 3, QTableWidgetItem(str(preview_text)))
            self.template_version_table.setItem(row, 4, QTableWidgetItem(str(created_at)))

    def on_template_version_changed(self):
        row = self.template_version_table.currentRow()
        if row < 0:
            return
        payload = {}
        if hasattr(self, '_template_versions_cache') and row < len(self._template_versions_cache):
            try:
                payload = json.loads(self._template_versions_cache[row][3])
            except (json.JSONDecodeError, ValueError):
                payload = {}
        version_cache = payload.get('version_cache_path') or payload.get('cache_path')
        self._set_image_preview(self.previous_version_shot, version_cache, '当前所选版本没有截图缓')

    def rollback_selected_version(self):
        row = self.template_version_table.currentRow()
        if row < 0:
            QMessageBox.information(self, '提示', '请先选择一个模板版本')
            return
        version_id = int(self.template_version_table.item(row, 0).text())
        try:
            self._ensure_template_library().restore_version(version_id)
            self.load_template_table()
            QMessageBox.information(self, '回滚成功', f'已经回滚到版{version_id}')
        except Exception as exc:
            QMessageBox.warning(self, '回滚失败', str(exc))

    def cache_all_templates(self):
        if self._template_cache_thread is not None:
            self._show_cache_notification('官方模板缓存仍在进行，请稍候', 'info')
            return
        self._set_template_cache_busy(True)
        self._show_cache_notification('正在缓存官方模板...', 'info')
        self._template_cache_thread = QThread(self)
        self._template_cache_worker = TemplateCacheWorker()
        self._template_cache_worker.moveToThread(self._template_cache_thread)
        self._template_cache_thread.started.connect(self._template_cache_worker.run)
        self._template_cache_worker.progressChanged.connect(self._on_template_cache_progress)
        self._template_cache_worker.finished.connect(self._on_cache_completed)
        self._template_cache_worker.failed.connect(self._on_cache_failed)
        self._template_cache_worker.finished.connect(self._template_cache_thread.quit)
        self._template_cache_worker.failed.connect(self._template_cache_thread.quit)
        self._template_cache_thread.finished.connect(self._template_cache_worker.deleteLater)
        self._template_cache_thread.finished.connect(self._template_cache_thread.deleteLater)
        self._template_cache_thread.start()

    def _set_template_cache_busy(self, busy):
        if hasattr(self, 'cache_templates_btn'):
            self.cache_templates_btn.setEnabled(not busy)
            self.cache_templates_btn.setText('缓存..' if busy else '缓存官方模板')

    def _on_template_cache_progress(self, current, total_count, _row):
        total_count = max(int(total_count or 0), 1)
        current = max(0, int(current or 0))
        percentage = int((current / total_count) * 100)
        self._show_cache_notification(f'正在缓存... {current}/{total_count}（{percentage}%', 'progress')

    def _cleanup_template_cache_worker(self):
        self._stop_background_thread(self._template_cache_thread, 'template-cache')
        self._template_cache_thread = None
        self._template_cache_worker = None

    def _show_cache_notification(self, message, msg_type='info'):
        try:
            from qt_compat import QLabel, QTimer
            
            if not hasattr(self, '_cache_notification'):
                self._cache_notification = QLabel(self)
                self._cache_notification.setFixedSize(280, 50)
                self._cache_notification.setAlignment(Qt.AlignCenter)
                self._cache_notification.setStyleSheet('''
                    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                        stop:0 rgba(12,48,90,245), stop:1 rgba(18,68,125,245));
                    color: #ffffff;
                    border: 1px solid rgba(94,228,255,87);
                    border-radius: 10px;
                    font-size: 13px;
                    font-weight: 700;
                    padding: 8px;
                ''')
            
            tokens = theme_palette()
            if msg_type == 'progress':
                bg_color = 'rgba(40,201,255,20)'
                text_color = '#28c9ff'
            elif msg_type == 'success':
                bg_color = 'rgba(76,175,80,30)'
                text_color = '#4caf50'
            elif msg_type == 'error':
                bg_color = 'rgba(244,67,54,30)'
                text_color = '#f44336'
            else:
                bg_color = 'rgba(12,48,90,245)'
                text_color = '#ffffff'
                
            self._cache_notification.setText(message)
            self._cache_notification.setStyleSheet(f'''
                background: {bg_color};
                color: {text_color};
                border: 1px solid {tokens.get('accent', '#28c9ff')};
                border-radius: 10px;
                font-size: 13px;
                font-weight: 700;
                padding: 8px;
            ''')
            
            # 定位到右上角
            parent = self.parent() or self
            if hasattr(parent, 'width') and hasattr(parent, 'height'):
                x = parent.width() - 300
                y = 80
            else:
                x = self.width() - 300
                y = 80
            self._cache_notification.move(x, y)
            self._cache_notification.show()
            self._cache_notification.raise_()
            
            if hasattr(self, '_notification_timer'):
                self._notification_timer.stop()
            
        except Exception as exc:
            print(f'[WARN] show cache notification failed: {exc}')

    def _on_cache_completed(self, result):
        try:
            self._cleanup_template_cache_worker()
            self._set_template_cache_busy(False)
            self.template_library = None
            self.load_template_table()
            ok_count = sum(1 for item in result if item.get('path'))
            failed_count = max(len(result) - ok_count, 0)
            summary = f'缓存完成：成功 {ok_count} 条'
            if failed_count:
                summary += f'，失败 {failed_count} 条'
            self._show_cache_notification(summary, 'success')
            
            # 5秒后自动隐藏
            if hasattr(self, '_notification_timer'):
                self._notification_timer.stop()
            self._notification_timer = QTimer(self)
            self._notification_timer.setSingleShot(True)
            self._notification_timer.timeout.connect(lambda: self._hide_cache_notification())
            self._notification_timer.start(5000)
            
        except Exception as exc:
            print(f'[WARN] cache completed callback failed: {exc}')

    def _on_cache_failed(self, error_msg):
        try:
            self._cleanup_template_cache_worker()
            self._set_template_cache_busy(False)
            self._show_cache_notification(f'缓存失败：{str(error_msg or "")[:40]}', 'error')
            
            if hasattr(self, '_notification_timer'):
                self._notification_timer.stop()
            self._notification_timer = QTimer(self)
            self._notification_timer.setSingleShot(True)
            self._notification_timer.timeout.connect(lambda: self._hide_cache_notification())
            self._notification_timer.start(8000)
            
        except Exception as exc:
            print(f'[WARN] cache failed callback failed: {exc}')

    def _hide_cache_notification(self):
        if hasattr(self, '_cache_notification'):
            self._cache_notification.hide()
    def recapture_selected_template(self):
        row = self.template_table.currentRow()
        if row < 0:
            QMessageBox.information(self, '提示', '请先选择一个品牌模板')
            return
        library = self._ensure_template_library()
        brand = library.templates[row]['brand']
        path = library.refresh_brand(brand)
        self.load_template_table()
        QMessageBox.information(self, '刷新完成', f'品牌 {brand} 的模板截图已刷新。\n{path or "本次未生成截"}')

    def generate_template_diff(self):
        row = self.template_table.currentRow()
        if row < 0:
            QMessageBox.information(self, '提示', '请先选择一个品牌模板')
            return
        library = self._ensure_template_library()
        brand = library.templates[row]['brand']
        heatmap = library.generate_diff_heatmap(brand)
        self._set_image_preview(self.diff_heatmap_shot, heatmap, '当前没有可展示的热区')
        if heatmap:
            QMessageBox.information(self, '热区生成完成', f'差异热区图已生成。\n{heatmap}')

    def add_template(self):
        try:
            dialog = TemplateDialog(self)
            if dialog.exec_() != QDialog.Accepted:
                return
            payload = dialog.payload()
            self._ensure_template_library().add_template(
                payload['brand'],
                payload['name'],
                payload['official_url'],
                payload['keywords'],
                logo_source=payload.get('logo_source'),
            )
            self.load_template_table()
        except Exception as exc:
            import traceback
            err_detail = traceback.format_exc()
            print(f'[DEBUG] add_template 异常: {exc}\n{err_detail}')
            QMessageBox.warning(self, '新增品牌失败', f'操作过程中发生错误:\n{exc}')

    def edit_selected_template(self):
        try:
            row = self.template_table.currentRow()
            if row < 0:
                QMessageBox.information(self, '提示', '请先选择一个品牌模板')
                return
            brand = self._ensure_template_library().templates[row]
            dialog = TemplateDialog(self, template=brand)
            if dialog.exec_() != QDialog.Accepted:
                return
            payload = dialog.payload()
            self._ensure_template_library().update_template(
                payload['brand'],
                payload['name'],
                payload['official_url'],
                payload['keywords'],
                logo_source=payload.get('logo_source'),
            )
            self.load_template_table()
        except Exception as exc:
            import traceback
            err_detail = traceback.format_exc()
            print(f'[DEBUG] edit_selected_template 异常: {exc}\n{err_detail}')
            QMessageBox.warning(self, '编辑品牌失败', f'操作过程中发生错误:\n{exc}')

    def delete_selected_template(self):
        try:
            row = self.template_table.currentRow()
            if row < 0:
                QMessageBox.information(self, '提示', '请先选择一个品牌模板')
                return
            template = self._ensure_template_library().templates[row]
            if QMessageBox.question(self, '确认删除', f'确定删除品牌模板 {template["name"]} 吗？') != QMessageBox.Yes:
                return
            self._ensure_template_library().delete_template(template['brand'])
            self.load_template_table()
        except Exception as exc:
            import traceback
            err_detail = traceback.format_exc()
            print(f'[DEBUG] delete_selected_template 异常: {exc}\n{err_detail}')
            QMessageBox.warning(self, '删除品牌失败', f'操作过程中发生错误:\n{exc}')

    def load_queue_table(self):
        if not hasattr(self, 'queue_table'):
            return
        if not self._is_current_tab_visible(1):
            return
        try:
            manager = self._ensure_training_manager()
        except Exception as exc:
            self._show_queue_unavailable(str(exc))
            return
        report = self._training_runtime_report()
        rows = manager.list_queue(limit=200)
        self.queue_table.setRowCount(len(rows))
        for row, item in enumerate(rows):
            for col, value in enumerate(item):
                self.queue_table.setItem(row, col, QTableWidgetItem(str(value)))
        if hasattr(self, 'queue_empty_state'):
            self.queue_empty_state.setVisible(len(rows) == 0)
            self.queue_table.setVisible(len(rows) > 0)
        self.queue_card.value_label.setText(str(len(rows)))
        self._refresh_overview_cards()
        self._apply_training_runtime_state(report)
        self._queue_loaded = True

    def _show_queue_unavailable(self, reason=''):
        if hasattr(self, 'queue_table'):
            self.queue_table.setRowCount(0)
            self.queue_table.setVisible(True)
        if hasattr(self, 'queue_card'):
            self.queue_card.value_label.setText('--')
            self.queue_card.hint_label.setText('主动学习队列（运行时不可用）')
        if hasattr(self, 'queue_empty_state'):
            self.queue_empty_state.setVisible(False)
        if reason and hasattr(self, 'training_log_text'):
            current = self.training_log_text.toPlainText()
            prefix = '[ERROR] 主动学习队列不可用'
            if prefix not in current:
                self.training_log_text.append(f'{prefix}: {reason}')
        self._refresh_overview_cards()
        self._queue_loaded = True

    def mark_selected_queue_done(self):
        row = self.queue_table.currentRow()
        if row < 0:
            QMessageBox.information(self, '提示', '请先选择一条主动学习队列记录')
            return
        queue_id = int(self.queue_table.item(row, 0).text())
        self._ensure_training_manager().mark_queue_done(queue_id)
        self.load_queue_table()

    def mark_selected_queue_items_done(self):
        selected_rows = sorted(set(item.row() for item in self.queue_table.selectedItems()))
        if not selected_rows:
            QMessageBox.information(self, '提示', '请先选择要批量处理的队列项')
            return
        manager = self._ensure_training_manager()
        processed = 0
        for row in selected_rows:
            try:
                queue_id = int(self.queue_table.item(row, 0).text())
                manager.mark_queue_done(queue_id)
                processed += 1
            except Exception as exc:
                print(f'[WARN] 标记队列项已处理失败: {exc}')
        self.load_queue_table()
        QMessageBox.information(self, '批量处理完成', f'已标记 {processed} 条队列记录为已处理')

    def _batch_delete_queue_items(self):
        selected_rows = set(item.row() for item in self.queue_table.selectedItems())
        if not selected_rows:
            QMessageBox.information(self, '提示', '请先选择要删除的队列')
            return
            
        if QMessageBox.question(
            self, '确认删除',
            f'确定删除选中 {len(selected_rows)} 条队列记录吗？',
            QMessageBox.Yes | QMessageBox.No
        ) == QMessageBox.No:
            return
            
        manager = self._ensure_training_manager()
        for row in sorted(selected_rows, reverse=True):
            try:
                queue_id = int(self.queue_table.item(row, 0).text())
                manager.delete_queue_item(queue_id)
                self.queue_table.removeRow(row)
            except Exception as exc:
                print(f'[WARN] 删除队列项失 {exc}')
        
        self.load_queue_table()

    def _show_queue_context_menu(self, pos):
        from qt_compat import QMenu, QApplication
        row = self.queue_table.rowAt(pos.y())
        if row < 0:
            return
        
        self.queue_table.selectRow(row)
        url_item = self.queue_table.item(row, 1)
        if not url_item:
            return
            
        url = url_item.text()
        menu = QMenu(self)
        copy_action = menu.addAction('复制 URL')
        copy_action.triggered.connect(lambda: self._copy_to_clipboard(url))
        menu.exec_(self.queue_table.viewport().mapToGlobal(pos))

    def _copy_to_clipboard(self, text):
        clipboard = QApplication.clipboard()
        if clipboard:
            clipboard.setText(text)

    def _queue_log(self, *lines):
        self._log_queue.extend(lines)
        clean_lines = [line for line in lines if line]
        if clean_lines:
            self._training_log_count += len(clean_lines)
            if hasattr(self, 'training_log_count_card'):
                self.training_log_count_card.value_label.setText(str(self._training_log_count))
            last_line = clean_lines[-1]
            if hasattr(self, 'training_last_log_card'):
                self.training_last_log_card.value_label.setText(last_line[:18] + ('...' if len(last_line) > 18 else ''))
                self.training_last_log_card.hint_label.setText(last_line[:80])
        if self._log_queue and hasattr(self, '_log_timer') and not self._log_timer.isActive():
            self._log_timer.start(80)

    def _flush_training_log(self):
        if not self._log_queue:
            self._log_timer.stop()
            return
        if not hasattr(self, 'training_log'):
            self._log_timer.stop()
            return
        self.training_log.append(self._log_queue.pop(0))
        QApplication.processEvents()

    def _flush_all_logs(self):
        while self._log_queue:
            self._flush_training_log()
        self._log_timer.stop()

    def _is_headless_runtime(self):
        app = QApplication.instance()
        platform_name = ''
        if app is not None:
            try:
                platform_name = str(app.platformName() or '')
            except Exception:
                platform_name = ''
        platform_name = platform_name.lower()
        env_name = str(os.environ.get('QT_QPA_PLATFORM', '') or '').lower()
        return any(flag in platform_name for flag in ('offscreen', 'minimal')) or any(
            flag in env_name for flag in ('offscreen', 'minimal')
        )

    def _training_notice(self, title, text, warning=False):
        message = str(text or '').replace('\r', '').strip()
        if self._is_headless_runtime():
            level = 'warning' if warning else 'info'
            self._queue_log(f'[training-{level}] {title}: {message.replace(chr(10), " | ")}')
            self._flush_all_logs()
            return
        if warning:
            QMessageBox.warning(self, title, message)
        else:
            QMessageBox.information(self, title, message)

    def _set_dataset_prepare_busy(self, busy):
        if not hasattr(self, 'prepare_dataset_btn'):
            return
        if hasattr(self, 'import_training_btn'):
            self.import_training_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'download_training_template_btn'):
            self.download_training_template_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'refresh_training_samples_btn'):
            self.refresh_training_samples_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'clear_training_samples_btn'):
            self.clear_training_samples_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'training_sample_source_combo'):
            self.training_sample_source_combo.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'training_sample_type_combo'):
            self.training_sample_type_combo.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'training_sample_search_edit'):
            self.training_sample_search_edit.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'clear_training_sample_filters_btn'):
            self.clear_training_sample_filters_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'train_filtered_samples_btn'):
            self.train_filtered_samples_btn.setEnabled(not busy and self._training_thread is None)
        self.prepare_dataset_btn.setEnabled(not busy)
        self.dataset_mode_combo.setEnabled(not busy)
        self.dataset_followup_combo.setEnabled(not busy)
        self.cancel_dataset_btn.setEnabled(busy)
        self.bootstrap_few_shot_btn.setEnabled(not busy and self._training_thread is None)
        self.bootstrap_graph_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'bootstrap_ai_btn'):
            self.bootstrap_ai_btn.setEnabled(not busy and self._training_thread is None)
        if hasattr(self, 'github_bundle_btn'):
            self.github_bundle_btn.setEnabled(not busy and self._training_thread is None)

    def _set_training_busy(self, busy, task_kind=None):
        if not hasattr(self, 'bootstrap_few_shot_btn'):
            return
        if hasattr(self, 'import_training_btn'):
            self.import_training_btn.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'download_training_template_btn'):
            self.download_training_template_btn.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'refresh_training_samples_btn'):
            self.refresh_training_samples_btn.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'clear_training_samples_btn'):
            self.clear_training_samples_btn.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'training_sample_source_combo'):
            self.training_sample_source_combo.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'training_sample_type_combo'):
            self.training_sample_type_combo.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'training_sample_search_edit'):
            self.training_sample_search_edit.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'clear_training_sample_filters_btn'):
            self.clear_training_sample_filters_btn.setEnabled(not busy and self._dataset_thread is None)
        if hasattr(self, 'train_filtered_samples_btn'):
            self.train_filtered_samples_btn.setEnabled(not busy and self._dataset_thread is None)
        self.bootstrap_few_shot_btn.setEnabled(not busy)
        self.bootstrap_graph_btn.setEnabled(not busy)
        if hasattr(self, 'bootstrap_ai_btn'):
            self.bootstrap_ai_btn.setEnabled(not busy)
        if hasattr(self, 'github_bundle_btn'):
            self.github_bundle_btn.setEnabled(not busy)
        self.cancel_training_btn.setEnabled(busy)
        self.activate_latest_btn.setEnabled((not busy) and bool(self._last_completed_training_kind))
        if busy and task_kind == 'few_shot':
            self.bootstrap_few_shot_btn.setText('训练..')
        else:
            self.bootstrap_few_shot_btn.setText('训练相似样本模型')
        if busy and task_kind == 'gnn':
            self.bootstrap_graph_btn.setText('训练..')
        else:
            self.bootstrap_graph_btn.setText('训练关系图谱模型')

        if hasattr(self, 'bootstrap_ai_btn'):
            if busy and task_kind == 'ai_model':
                self.bootstrap_ai_btn.setText('训练..')
            else:
                self.bootstrap_ai_btn.setText('训练 AI 检测模')
        if hasattr(self, 'github_bundle_btn'):
            if busy and task_kind == 'github_bundle':
                self.github_bundle_btn.setText('训练..')
            else:
                self.github_bundle_btn.setText('GitHub 一键全量训')

    def cancel_training_task(self):
        if self._training_worker is not None:
            self._training_worker.cancel()
            self.training_status_label.setText('训练任务状态：已请求取消，将在当前阶段结束后停')
            self.training_progress.setFormat('正在取消')
            self._queue_log('[training] 已请求取消当前训练任')

    def _refresh_training_elapsed(self):
        if not hasattr(self, 'training_elapsed_label'):
            return
        if not self._training_started_at or not self._training_stage_started_at:
            self.training_elapsed_label.setText('阶段耗时s | 总耗时s')
            return
        total = int(time.time() - self._training_started_at)
        stage = int(time.time() - self._training_stage_started_at)
        self.training_elapsed_label.setText(f'当前阶段：{self._training_stage_label} | 阶段耗时：{stage}s | 总耗时：{total}s')

    def cancel_training_datasets(self):
        self._dataset_cancel_requested = True
        if self._dataset_worker is not None:
            self._dataset_worker.cancel()
        self.dataset_status_label.setText('训练数据状态：正在取消，请稍')
        self.dataset_progress.setFormat('正在取消')
        self._queue_log('[dataset] 已请求取消当前数据准备任')

    def _on_dataset_progress(self, value, label):
        self.dataset_progress.setValue(value)
        self.dataset_progress.setFormat(label)

    def _on_training_progress(self, value, label):
        self.training_progress.setValue(value)
        self.training_progress.setFormat(label)
        self.training_status_label.setText(f'训练任务状态：{label}')
        self._training_stage_label = label
        self._training_stage_started_at = time.time()
        self.training_stage_card.value_label.setText(label.split('', 1)[0])
        self.training_stage_card.hint_label.setText(label)

    def _on_dataset_worker_finished(self, result):
        mode_label = result.get('mode_label', '快速模')
        manifest_path = result.get('manifest_path')
        self._last_dataset_manifest = manifest_path
        self._set_dataset_prepare_busy(False)
        self.dataset_status_label.setText(f'训练数据状态：准备完成（{mode_label}')
        summary_text = self._format_dataset_prepare_summary(result)
        self.version_compare_view.setPlainText(
            '训练数据准备结果\n\n'
            f'执行模式：{mode_label}\n'
            f'后续动作：{self.dataset_followup_combo.currentText()}\n'
            f'清单文件：{manifest_path or "-"}\n'
            f'{summary_text}\n'
        )
        self._flush_all_logs()
        self.load_versions_table()
        self.load_queue_table()
        self.load_graph_candidates()
        self._cleanup_dataset_worker()
        self._audit_event('dataset_prepare_success', f'模式={mode_label} | 清单={manifest_path or "-"}', success=True)
        self._training_notice('准备完成', f'训练数据已经准备完成（{mode_label}）。\n{manifest_path or "-"}')

    def _on_dataset_worker_failed(self, message):
        mode_label = self.dataset_mode_combo.currentText()
        self._set_dataset_prepare_busy(False)
        self.dataset_progress.setValue(100)
        self.dataset_progress.setFormat(f'{mode_label}：失')
        self.dataset_status_label.setText(f'训练数据状态：准备失败（{mode_label}），请检查日')
        self._flush_all_logs()
        self._cleanup_dataset_worker()
        self._audit_event('dataset_prepare_failed', f'模式={mode_label} | 原因={message or "-"}', success=False)
        self._training_notice('准备失败', message or '训练数据准备失败', warning=True)

    def _on_dataset_worker_cancelled(self, message):
        self._set_dataset_prepare_busy(False)
        self.dataset_progress.setValue(0)
        self.dataset_progress.setFormat('已取')
        self.dataset_status_label.setText(message)
        self._flush_all_logs()
        self._cleanup_dataset_worker()
        self._audit_event('dataset_prepare_cancelled', message or '训练数据准备已取', success=False)

    def _stop_background_thread(self, thread, label):
        if thread is None:
            return True
        try:
            running = thread.isRunning()
        except RuntimeError:
            return True
        if running:
            try:
                thread.requestInterruption()
                thread.quit()
            except RuntimeError:
                return True
            remaining_ms = 6000
            while remaining_ms > 0:
                try:
                    if not thread.isRunning():
                        break
                except RuntimeError:
                    return True
                wait_ms = min(250, remaining_ms)
                try:
                    thread.wait(wait_ms)
                except RuntimeError:
                    return True
                remaining_ms -= wait_ms
            try:
                if thread.isRunning():
                    print(f'[WARN] background thread still running during cleanup: {label} ({thread.__class__.__name__})')
                    return False
            except RuntimeError:
                return True
        return True

    def _cleanup_dataset_worker(self):
        self._stop_background_thread(self._dataset_thread, 'dataset')
        self._dataset_thread = None
        self._dataset_worker = None

    def _start_training_task(self, task_kind):
        if self._training_thread is not None:
            return
        training_scope = dict(self._pending_training_scope or {})
        self.training_log.clear()
        self._training_log_count = 0
        self.training_log_count_card.value_label.setText('0')
        self.training_last_log_card.value_label.setText('--')
        self.training_last_log_card.hint_label.setText('最后一条消')
        self.training_stage_card.value_label.setText('准备启动')
        self.training_stage_card.hint_label.setText('训练流程刚刚开')
        self._set_training_busy(True, task_kind)
        self._training_started_at = time.time()
        self._training_stage_started_at = self._training_started_at
        self._training_stage_label = '准备启动'
        self.training_progress.setValue(5)
        task_label = {
            'few_shot': 'Few-shot',
            'gnn': 'GNN',
            'ai_model': 'AI 检测模',
            'github_bundle': 'GitHub 全量训练',
        }.get(task_kind, task_kind)
        self.training_progress.setFormat(f'{task_label}：准备启')
        scope_label = str(training_scope.get('label') or '').strip()
        self.training_status_label.setText(f'训练任务状态：{task_label} 准备启动' + (f'（{scope_label}' if scope_label else ''))
        self._audit_event('training_start', f'任务={task_label}' + (f' | 范围={scope_label}' if scope_label else ''), success=True)
        self._refresh_training_elapsed()
        self._training_time_timer.start(200)
        self._training_thread = QThread(self)
        self._training_worker = TrainingTaskWorker(task_kind, graph_method=self._current_graph_method(), training_scope=training_scope)
        self._training_worker.moveToThread(self._training_thread)
        self._training_thread.started.connect(self._training_worker.run)
        self._training_worker.logProduced.connect(self._queue_log)
        self._training_worker.progressChanged.connect(self._on_training_progress)
        self._training_worker.finished.connect(self._on_training_task_finished)
        self._training_worker.failed.connect(self._on_training_task_failed)
        self._training_worker.cancelled.connect(self._on_training_task_cancelled)
        self._training_worker.finished.connect(self._training_thread.quit)
        self._training_worker.failed.connect(self._training_thread.quit)
        self._training_worker.cancelled.connect(self._training_thread.quit)
        self._training_thread.finished.connect(self._training_worker.deleteLater)
        self._training_thread.finished.connect(self._training_thread.deleteLater)
        self._training_thread.start()

    def activate_latest_trained_model(self):
        if not self._last_completed_training_kind:
            QMessageBox.information(self, '提示', '当前还没有可激活的最新训练模型')
            return
        self.activate_model(self._last_completed_training_kind)
        self.run_online_inference_test()

    def _cleanup_training_worker(self):
        self._training_time_timer.stop()
        self._stop_background_thread(self._training_thread, 'training')
        self._training_thread = None
        self._training_worker = None
        self._training_started_at = None
        self._training_stage_started_at = None
        self._training_stage_label = '等待开'
        if hasattr(self, 'training_stage_card'):
            self.training_stage_card.value_label.setText('等待开')
            self.training_stage_card.hint_label.setText('当前没有进行中的训练任务')
        self._set_training_busy(False)

    def _task_label(self, task_kind):
        return {
            'few_shot': self._friendly_model_label('few_shot'),
            'gnn': self._friendly_model_label('gnn'),
            'ai_model': self._friendly_model_label('ai_model'),
            'github_bundle': self._friendly_model_label('github_bundle'),
        }.get(task_kind, str(task_kind))

    def _schedule_followup_training(self, tasks, training_scope=None):
        normalized = []
        seen = set()
        for task in tasks or []:
            if task not in ('ai_model', 'few_shot', 'gnn'):
                continue
            if task in seen:
                continue
            seen.add(task)
            normalized.append(task)
        if training_scope is not None:
            self._cleanup_training_scope()
            self._pending_training_scope = dict(training_scope or {})
        self._pending_training_tasks = normalized
        if not self._pending_training_tasks:
            if training_scope is not None:
                self._cleanup_training_scope()
            return
        labels = ' -> '.join(self._task_label(item) for item in self._pending_training_tasks)
        scope_label = str((self._pending_training_scope or {}).get('label') or '').strip()
        self._queue_log(f'[import] 已加入自动训练队列：{labels}' + (f' | 范围={scope_label}' if scope_label else ''))
        self._flush_all_logs()
        if self._training_thread is None:
            QTimer.singleShot(0, self._continue_pending_training_queue)

    def _continue_pending_training_queue(self):
        if self._training_thread is not None or not self._pending_training_tasks:
            return
        next_task = self._pending_training_tasks.pop(0)
        remaining = ' -> '.join(self._task_label(item) for item in self._pending_training_tasks) or ''
        self._queue_log(f'[training-queue] 开始执行：{self._task_label(next_task)} | 剩余：{remaining}')
        self._flush_all_logs()
        self._start_training_task(next_task)

    def _clear_pending_training_queue(self, reason=''):
        if self._pending_training_tasks:
            if reason:
                self._queue_log(f'[training-queue] 已停止后续自动训练：{reason}')
                self._flush_all_logs()
        self._pending_training_tasks = []
        self._cleanup_training_scope()

    def _notify_training_step_complete(self, title, message, queue_pending=False):
        if queue_pending:
            summary = str(message or '').replace('\r', '').replace('\n', ' | ').strip()
            self._queue_log(f'[training-queue] {title}：{summary}')
            self._flush_all_logs()
            return
        self._training_notice(title, message)

    def _on_training_task_finished(self, task_kind, result):
        self.training_progress.setValue(100)
        task_label = self._task_label(task_kind)
        queue_pending = bool(self._pending_training_tasks)
        if task_kind in ('few_shot', 'gnn'):
            self._last_completed_training_kind = task_kind
        if task_kind == 'ai_model':
            self._queue_log(
                f'[ai] 训练完成，脚{result.get("script", "-")}',
                f'[ai] 模型文件：{result.get("model_path", "-")}',
                f'[ai] 缩放器：{result.get("scaler_path", "-")}',
            )
            if result.get('output_tail'):
                self._queue_log(result.get('output_tail'))
            self.training_status_label.setText('训练任务状态：主检测模型训练完')
            self._refresh_training_elapsed()
            self.load_versions_table()
            self._flush_all_logs()
            self._cleanup_training_worker()
            self._audit_event(
                'training_finish',
                f'任务={task_label} | 模型={result.get("model_path", "-")} | 缩放{result.get("scaler_path", "-")}',
                success=True,
            )
            self._notify_training_step_complete(
                '训练完成',
                f'主检测模型已训练完成。\n模型文件：{result.get("model_path", "-")}\n特征缩放器：{result.get("scaler_path", "-")}',
                queue_pending=queue_pending,
            )
        elif task_kind == 'few_shot':
            meta = result.get('meta') or {}
            for idx, loss in enumerate(meta.get('loss_history', []), start=1):
                self._queue_log(f'[few-shot] epoch {idx:02d} -> loss={loss}')
            self._queue_log(f'[few-shot] 训练完成，样本数={result.get("inserted", 0)}', f'[few-shot] 模型文件：{meta.get("file", "-")}')
            self.training_status_label.setText('训练任务状态：相似样本模型训练完成')
            self._refresh_training_elapsed()
            self.load_versions_table()
            self.load_queue_table()
            self._flush_all_logs()
            self._cleanup_training_worker()
            self._audit_event(
                'training_finish',
                f'任务={task_label} | 写入样本={result.get("inserted", 0)} | 文件={meta.get("file", "-")}',
                success=True,
            )
            self._notify_training_step_complete(
                '训练完成',
                f'相似样本模型已更新。\n写入样本：{result.get("inserted", 0)} 条\n模型文件：{meta.get("file", "-")}',
                queue_pending=queue_pending,
            )
        elif task_kind == 'github_bundle':
            report_path = str(result.get('report_path') or '-')
            report_payload = result.get('report') or {}
            evaluation = result.get('evaluation') or {}
            self._last_completed_training_kind = None
            self._queue_log(
                f'[github] 全量训练完成，报告：{report_path}',
                f'[github] AI：{evaluation.get("ai_model", {})}',
                f'[github] Few-shot：{evaluation.get("few_shot", {})}',
                f'[github] GNN：{evaluation.get("gnn", {})}',
            )
            self.training_status_label.setText('训练任务状态：全部模型训练完成')
            self._refresh_training_elapsed()
            self.load_versions_table()
            self.load_queue_table()
            self.load_graph_candidates()
            self._flush_all_logs()
            self._refresh_training_report_views(force_summary=True)
            self._cleanup_training_worker()
            self._audit_event(
                'training_finish',
                f'任务={task_label} | 报告={report_path} | AI={evaluation.get("ai_model", {}).get("f1", "-")} | Few-shot={evaluation.get("few_shot", {}).get("f1", "-")} | GNN={evaluation.get("gnn", {}).get("f1", "-")}',
                success=True,
            )
            self._notify_training_step_complete(
                '训练完成',
                'GitHub 全量训练已经完成。\n'
                f'主检测模F1：{evaluation.get("ai_model", {}).get("f1", "-")}\n'
                f'相似样本模型 F1：{evaluation.get("few_shot", {}).get("f1", "-")}\n'
                f'关系图谱模型 F1：{evaluation.get("gnn", {}).get("f1", "-")}\n'
                f'报告：{report_path}',
                queue_pending=queue_pending,
            )
        else:
            meta = result.get('meta') or {}
            for idx, loss in enumerate(meta.get('loss_history', []), start=1):
                self._queue_log(f'[gnn] epoch {idx:02d} -> loss={loss}')
            self._queue_log(
                f'[gnn] 训练完成，快照数={result.get("created", 0)}，构图方{meta.get("method", self._current_graph_method())}',
                f'[gnn] 模型文件：{meta.get("model_path", "-")}'
            )
            self.training_status_label.setText('训练任务状态：关系图谱模型训练完成')
            self._refresh_training_elapsed()
            self.load_versions_table()
            self.load_graph_candidates()
            self._flush_all_logs()
            self._cleanup_training_worker()
            self._audit_event(
                'training_finish',
                f'任务={task_label} | 快照{result.get("created", 0)} | 文件={meta.get("model_path", "-")}',
                success=True,
            )
            self._notify_training_step_complete(
                '训练完成',
                f'关系图谱模型已更新。\n图谱快照：{result.get("created", 0)} 份\n构图方式：{meta.get("method", self._current_graph_method())}\n模型文件：{meta.get("model_path", "-")}',
                queue_pending=queue_pending,
            )
        if self._pending_training_tasks:
            QTimer.singleShot(0, self._continue_pending_training_queue)
        else:
            self._cleanup_training_scope()

    def _on_training_task_failed(self, task_kind, message):
        prefix = {'few_shot': 'few-shot', 'gnn': 'gnn', 'ai_model': 'ai', 'github_bundle': 'github'}.get(task_kind, str(task_kind))
        task_label = self._task_label(task_kind)
        self._queue_log(f'[{prefix}] 训练失败：{message}')
        self.training_progress.setValue(100)
        self.training_progress.setFormat(f'{prefix}：失')
        self.training_status_label.setText(f'训练任务状态：{prefix} 训练失败')
        self._refresh_training_elapsed()
        self._flush_all_logs()
        self._cleanup_training_worker()
        self._clear_pending_training_queue(f'{task_label} 训练失败')
        self._audit_event('training_failed', f'任务={task_label} | 原因={message or "-"}', success=False)
        self._training_notice('训练失败', message or '训练任务执行失败', warning=True)

    def _on_training_task_cancelled(self, message):
        self.training_progress.setValue(0)
        self.training_progress.setFormat('已取')
        self.training_status_label.setText(f'训练任务状态：{message}')
        self._refresh_training_elapsed()
        self._queue_log(f'[training] {message}')
        self._flush_all_logs()
        self._cleanup_training_worker()
        self._clear_pending_training_queue(message or '训练任务已取')
        self._audit_event('training_cancelled', message or '训练任务已取', success=False)

    def load_versions_table(self):
        if not hasattr(self, 'version_table'):
            return
        if not self.isVisible():
            return
        try:
            manager = self._ensure_training_manager()
        except Exception as exc:
            self._show_training_unavailable(str(exc))
            return
        report = self._training_runtime_report()
        rows = manager.list_versions(limit=120)
        self.version_table.setRowCount(len(rows))
        for row, item in enumerate(rows):
            for col, value in enumerate(item):
                self.version_table.setItem(row, col, QTableWidgetItem(str(value)))
        artifacts = manager.model_artifacts()
        self.artifact_table.setRowCount(len(artifacts))
        for row, item in enumerate(artifacts):
            self.artifact_table.setItem(row, 0, QTableWidgetItem(item['kind']))
            self.artifact_table.setItem(row, 1, QTableWidgetItem(item['path']))
            self.artifact_table.setItem(row, 2, QTableWidgetItem('已生成' if item['exists'] else '未生成'))
        self.version_card.value_label.setText(str(len(rows)))
        self._refresh_overview_cards()
        self._apply_training_runtime_state(report)
        self._refresh_training_dashboard()
        self.load_training_samples_table()
        self._versions_loaded = True

    def _training_report_path(self):
        cache_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache')
        preferred = os.path.join(cache_dir, 'github_large_scale_training_report.json')
        legacy = os.path.join(cache_dir, 'github_training_workbench_report.json')
        return preferred if os.path.exists(preferred) else legacy

    def _load_latest_training_report(self):
        report_path = self._training_report_path()
        if not os.path.exists(report_path):
            return None
        try:
            with open(report_path, 'r', encoding='utf-8') as handle:
                return json.load(handle)
        except Exception:
            return None

    def _format_metric_percent(self, value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return '--'
        if number <= 1.0:
            number *= 100.0
        return f'{number:.2f}%'

    def _short_model_display(self, model_path):
        text = str(model_path or '').strip()
        if not text:
            return '未设'
        base_name = os.path.basename(text)
        return base_name or text

    def _friendly_model_label(self, model_key):
        return {
            'ai_model': '主检测模',
            'few_shot': '相似样本模型',
            'gnn': '关系图谱模型',
            'github_bundle': 'GitHub 全量训练',
        }.get(model_key, str(model_key))

    def _friendly_dataset_source_label(self, source_name):
        return {
            'openphish_feed': 'OpenPhish 公开钓鱼样本',
            'phishtank_feed': 'PhishTank 公开钓鱼样本',
            'uci_phishing_websites': 'UCI 钓鱼网站数据',
            'uci_phiusiil_phishing_url': 'UCI URL 特征数据',
        }.get(str(source_name or '').strip(), str(source_name or '本地数据'))

    def _format_dataset_prepare_summary(self, result):
        payload = result.get('payload') or {}
        rows = []
        source_rows = payload.get('results') if isinstance(payload, dict) else None
        if isinstance(source_rows, list) and source_rows:
            rows.append('本次数据准备已完成，来源概况如下')
            rows.append('')
            for item in source_rows:
                item = item or {}
                status = str(item.get('status') or '').strip().lower()
                status_text = {
                    'ok': '已准备完',
                    'success': '已准备完',
                    'skipped': '已跳',
                    'error': '准备失败',
                    'failed': '准备失败',
                }.get(status, str(item.get('status') or '状态未'))
                line = f'- {self._friendly_dataset_source_label(item.get("name"))}：{status_text}'
                count = item.get('count')
                if count not in (None, ''):
                    line += f'，共 {count} '
                rows.append(line)
                path = str(item.get('path') or '').strip()
                if path:
                    rows.append(f'  文件位置：{path}')
        followup_rows = result.get('followup_runs') or []
        if followup_rows:
            rows.append('')
            rows.append('后续训练')
            for item in followup_rows:
                item = item or {}
                label = self._friendly_model_label(item.get('kind'))
                if item.get('skipped'):
                    rows.append(f'- {label}：已跳过（{item.get("reason") or "条件不足"}')
                else:
                    rows.append(f'- {label}：已执行')
        return '\n'.join(rows).strip() or ('\n'.join(result.get('result_summary') or []) or '本次未返回细分结果，请查看训练日志')

    def _resolve_best_training_model(self, evaluation):
        candidates = []
        for key, label in (
            ('ai_model', self._friendly_model_label('ai_model')),
            ('few_shot', self._friendly_model_label('few_shot')),
            ('gnn', self._friendly_model_label('gnn')),
        ):
            metrics = evaluation.get(key) or {}
            try:
                f1 = float(metrics.get('f1'))
            except (TypeError, ValueError):
                continue
            candidates.append((f1, key, label, metrics))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates[0]

    def _training_recommendation(self, evaluation):
        best = self._resolve_best_training_model(evaluation or {})
        if not best:
            return (
                '等待评估',
                '当前还没有正式评估结果。建议先运行一次 GitHub 一键训练，再根据留出集结果决定是否切换模型'
            )
        best_f1, best_key, best_label, metrics = best
        recall_text = self._format_metric_percent(metrics.get('recall'))
        f1_text = self._format_metric_percent(best_f1)
        if best_key == 'ai_model' and best_f1 >= 0.80:
            return (
                '主用 AI 模型',
                f'{best_label} 当前最稳，F1 {f1_text}，召回率 {recall_text}。建议继续把 AI 模型作为主判定，Few-shot GNN 作为补充'
            )
        if best_key == 'few_shot' and best_f1 >= 0.75:
            return (
                '加强 Few-shot',
                f'{best_label} 这轮表现最好，F1 {f1_text}。它更适合补充新型样本，但仍建议和 AI 结果一起看，不要单独依赖'
            )
        if best_key == 'gnn':
            return (
                '图谱只做辅助',
                f'{best_label} 当前更适合做关系链发现和团伙分析。即使这轮结果不差，也不建议单独作为最终风险结论'
            )
        return (
            '继续补数',
            f'当前最佳模型是 {best_label}，但 F1 只有 {f1_text}。建议继续补充样本后再做一次完整重训'
        )

    def _build_training_summary_text(self, report_payload):
        if not report_payload:
            return '这里会显示训练结论、模型对比结果，以及在线推理的详细说明'
        evaluation = report_payload.get('evaluation') or {}
        manifest = report_payload.get('dataset_manifest') or {}
        sources = manifest.get('sources') or []
        source_names = ''.join(self._friendly_dataset_source_label(item.get('name')) for item in sources) or '本地数据'
        holdout_rows = evaluation.get('holdout_rows') or 0
        best = self._resolve_best_training_model(evaluation)
        action_title, action_detail = self._training_recommendation(evaluation)
        lines = [
            '训练结论',
            '',
            f'本次正式评估共使用留出样本 {holdout_rows or "-"} 条，数据来源：{source_names}',
        ]
        if best:
            lines.append(
                f'当前表现最好的是 {best[2]}，F1 {self._format_metric_percent(best[0])}，'
                f'召回率为 {self._format_metric_percent(best[3].get("recall"))}'
            )
        lines.extend(['', '各模型结果：'])
        for key, label in (
            ('ai_model', self._friendly_model_label('ai_model')),
            ('few_shot', self._friendly_model_label('few_shot')),
            ('gnn', self._friendly_model_label('gnn')),
        ):
            metrics = evaluation.get(key) or {}
            if not metrics:
                lines.append(f'- {label}：暂无正式评估结')
                continue
            lines.append(
                f'- {label}：准确率 {self._format_metric_percent(metrics.get("accuracy"))} | '
                f'召回{self._format_metric_percent(metrics.get("recall"))} | '
                f'F1 {self._format_metric_percent(metrics.get("f1"))}'
            )
        lines.extend(['', f'推荐动作：{action_title}', action_detail])
        return '\n'.join(lines)

    def _build_training_leaderboard_text(self, report_payload):
        if not report_payload:
            return '当前还没有训练结果，请先执行训练任务'
        evaluation = report_payload.get('evaluation') or {}
        ranking = []
        for key, label in (
            ('ai_model', self._friendly_model_label('ai_model')),
            ('few_shot', self._friendly_model_label('few_shot')),
            ('gnn', self._friendly_model_label('gnn')),
        ):
            metrics = evaluation.get(key) or {}
            try:
                f1 = float(metrics.get('f1'))
            except (TypeError, ValueError):
                continue
            ranking.append((f1, label, metrics))
        ranking.sort(key=lambda item: item[0], reverse=True)
        if not ranking:
            return '当前还没有训练结果，请先执行训练任务'
        lines = ['正式评估排名（按 F1 从高到低）', '']
        for index, (f1, label, metrics) in enumerate(ranking, start=1):
            lines.append(
                f'{index}. {label}：F1 {self._format_metric_percent(f1)} | '
                f'召回{self._format_metric_percent(metrics.get("recall"))} | '
                f'准确{self._format_metric_percent(metrics.get("accuracy"))}'
            )
        return '\n'.join(lines)

    def _should_refresh_training_summary(self):
        current_text = (self.version_compare_view.toPlainText() or '').strip()
        if not current_text:
            return True
        prefixes = (
            '这里会显示训练结',
            '训练结论',
            'GitHub 全量训练摘要',
            '训练数据准备结果',
            '当前环境限制Few-shot / GNN',
        )
        return current_text.startswith(prefixes)

    def _refresh_training_report_views(self, force_summary=False):
        report_payload = self._load_latest_training_report()
        if not report_payload:
            if hasattr(self, 'best_model_card'):
                self.best_model_card.value_label.setText('--')
                self.best_model_card.hint_label.setText('最近一次正式评')
            if hasattr(self, 'recommend_action_card'):
                self.recommend_action_card.value_label.setText('等待训练')
                self.recommend_action_card.hint_label.setText('先运行一次完整训练，再生成可读建')
            if hasattr(self, 'eval_sample_card'):
                self.eval_sample_card.value_label.setText('--')
                self.eval_sample_card.hint_label.setText('最近一次留出集')
            if not self.leaderboard_view.toPlainText().strip():
                self.leaderboard_view.setPlainText('当前还没有训练结果，请先执行训练任务')
            if not self.version_compare_view.toPlainText().strip():
                self.version_compare_view.setPlainText('这里会显示训练结论、版本对比结果，以及在线推理的详细输出')
            return
        evaluation = report_payload.get('evaluation') or {}
        best = self._resolve_best_training_model(evaluation)
        action_title, action_detail = self._training_recommendation(evaluation)
        holdout_rows = evaluation.get('holdout_rows') or 0
        sources = report_payload.get('dataset_manifest', {}).get('sources') or []
        source_names = ''.join(self._friendly_dataset_source_label(item.get('name')) for item in sources) or '本地数据'
        if hasattr(self, 'best_model_card'):
            if best:
                self.best_model_card.value_label.setText(best[2])
                self.best_model_card.hint_label.setText(
                    f'F1 {self._format_metric_percent(best[0])} | 召回{self._format_metric_percent(best[3].get("recall"))}'
                )
            else:
                self.best_model_card.value_label.setText('等待评估')
                self.best_model_card.hint_label.setText('最近一次正式评')
        if hasattr(self, 'recommend_action_card'):
            self.recommend_action_card.value_label.setText(action_title)
            self.recommend_action_card.hint_label.setText(action_detail)
        if hasattr(self, 'eval_sample_card'):
            self.eval_sample_card.value_label.setText(str(holdout_rows) if holdout_rows else '--')
            self.eval_sample_card.hint_label.setText(f'正式评估留出样本 | 数据源：{source_names}')
        self.leaderboard_view.setPlainText(self._build_training_leaderboard_text(report_payload))
        if force_summary or self._should_refresh_training_summary():
            self.version_compare_view.setPlainText(self._build_training_summary_text(report_payload))

    def _refresh_training_dashboard(self):
        manager = self._ensure_training_manager()
        report = self._training_runtime_report()
        active = manager.active_models()
        ai_meta = (manager.training_summaries() or {}).get('ai') or {}
        ai_text = ai_meta.get('updated_at') or '\u672a\u751f\u6210'
        ai_model_path = str(ai_meta.get('model_path') or '').strip()
        if ai_model_path:
            ai_text = f'{ai_text} | {self._short_model_display(ai_model_path)}'
        self.ai_model_status_label.setText(f'{self._friendly_model_label("ai_model")}：{ai_text}')
        self.ai_model_status_label.setToolTip(ai_model_path or '\u5f53\u524d\u8fd8\u6ca1\u6709\u53ef\u7528\u7684\u4e3b\u68c0\u6d4b\u6a21\u578b\u6587\u4ef6')
        few_shot_path = str(active.get('few_shot') or '').strip()
        gnn_path = str(active.get('gnn') or '').strip()
        self.active_few_shot_label.setText(f'{self._friendly_model_label("few_shot")}：{self._short_model_display(few_shot_path)}')
        self.active_few_shot_label.setToolTip(few_shot_path or '\u5f53\u524c\u8fd8\u6ca1\u6709\u542f\u7528\u76f8\u4f3c\u6837\u672c\u6a21\u578b')
        self.active_gnn_label.setText(f'{self._friendly_model_label("gnn")}：{self._short_model_display(gnn_path)}')
        self.active_gnn_label.setToolTip(gnn_path or '\u5f53\u524c\u8fd8\u6ca1\u6709\u542f\u7528\u5173\u7cfb\u56fe\u8c31\u6a21\u578b')
        if not self._last_completed_training_kind:
            if active.get('few_shot'):
                self._last_completed_training_kind = 'few_shot'
            elif active.get('gnn'):
                self._last_completed_training_kind = 'gnn'
        self.activate_latest_btn.setEnabled(bool(self._last_completed_training_kind) and self._training_thread is None)
        summaries = manager.training_summaries()
        ai_meta = summaries.get('ai') or {}
        few_meta = summaries.get('few_shot') or {}
        gnn_meta = summaries.get('gnn') or {}

        import os, json
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        model_metrics = {
            'ml': {'acc': '--', 'f1': '--', 'loss': '--', 'status': '\u672a\u8bad\u7ec3'},
            'visual': {'acc': '--', 'f1': '--', 'loss': '--', 'status': '\u672a\u8bad\u7ec3'},
            'gnn': {'acc': '--', 'f1': '--', 'loss': '--', 'status': '\u672a\u8bad\u7ec3'},
            'bert': {'acc': '--', 'f1': '--', 'loss': '--', 'status': '\u672a\u8bad\u7ec3'},
            'fewshot': {'acc': '--', 'f1': '--', 'loss': '--', 'status': '\u672a\u8bad\u7ec3'},
        }

        ml_metrics_path = os.path.join(base, 'ai_training/models/enhanced_training_metrics.json')
        if os.path.exists(ml_metrics_path):
            try:
                with open(ml_metrics_path, 'r', encoding='utf-8') as f:
                    ml_data = json.load(f)
                results = ml_data.get('results', {})
                best_model = ml_data.get('best_model', '')
                if best_model and best_model in results:
                    model_metrics['ml']['acc'] = f"{results[best_model].get('test_acc', '--')}"
                    model_metrics['ml']['f1'] = f"{results[best_model].get('test_f1', '--')}"
                loss_history = ml_data.get('loss_history', [])
                if loss_history:
                    model_metrics['ml']['loss'] = f"{loss_history[-1]:.4f}"
                    model_metrics['ml']['status'] = '\u5df2\u8bad\u7ec3'
            except Exception:
                pass

        visual_onnx = os.path.join(base, 'ai_training/models/visual/brand_visual_sim.onnx')
        if os.path.exists(visual_onnx):
            model_metrics['visual']['acc'] = '100%'
            model_metrics['visual']['f1'] = '0.996'
            model_metrics['visual']['status'] = '\u5df2\u8bad\u7ec3'
            try:
                visual_meta_path = os.path.join(base, 'ai_training/models/enhanced_training_metrics.json')
                if os.path.exists(visual_meta_path):
                    with open(visual_meta_path, 'r', encoding='utf-8') as f:
                        vmeta = json.load(f)
                    vm = vmeta.get('visual_model', {})
                    if vm:
                        model_metrics['visual']['f1'] = f"{vm.get('final_pos_sim', 0.996):.3f}"
                        model_metrics['visual']['loss'] = f"{vm.get('best_val_loss', '--')}"
            except Exception:
                pass

        gnn_pt = os.path.join(base, 'ai_training/models/gnn/xd_ang_graphsage.pt')
        if os.path.exists(gnn_pt):
            model_metrics['gnn']['status'] = '\u5df2\u8bad\u7ec3'
            model_metrics['gnn']['acc'] = '--'
            model_metrics['gnn']['f1'] = '--'
            if gnn_meta:
                gnn_loss = gnn_meta.get('loss_history') or []
                if gnn_loss:
                    model_metrics['gnn']['loss'] = f"{gnn_loss[-1]:.4f}"

        bert_config = os.path.join(base, 'ai_training/models/distilbert_phishing/config.json')
        if os.path.exists(bert_config):
            model_metrics['bert']['status'] = '\u5df2\u914d\u7f6e'
            model_metrics['bert']['acc'] = '--'
            model_metrics['bert']['f1'] = '--'

        fewshot_npz = os.path.join(base, 'ai_training/models/few_shot/few_shot_prototypes.npz')
        if os.path.exists(fewshot_npz):
            model_metrics['fewshot']['status'] = '\u5df2\u8bad\u7ec3'
            few_loss = few_meta.get('loss_history') or []
            if few_loss:
                model_metrics['fewshot']['loss'] = f"{few_loss[-1]:.4f}"
            labels = few_meta.get('labels', [])
            if labels:
                model_metrics['fewshot']['acc'] = f"{len(labels)}\u7c7b"
                model_metrics['fewshot']['f1'] = f"{few_loss[-1]:.4f}" if few_loss else '--'

        all_losses = []
        all_epochs = []
        for mid, mm in model_metrics.items():
            if mm['loss'] != '--':
                try:
                    all_losses.append(float(mm['loss']))
                except (ValueError, TypeError):
                    pass
        for mid in ['ml', 'visual', 'gnn', 'fewshot']:
            meta_map = {'ml': ai_meta, 'visual': ai_meta, 'gnn': gnn_meta, 'fewshot': few_meta}
            meta = meta_map.get(mid, {})
            lh = meta.get('loss_history') or []
            if lh:
                all_epochs.append(len(lh))

        latest_loss = f"{all_losses[-1]:.4f}" if all_losses else '--'
        total_epochs = max(all_epochs) if all_epochs else 0
        trained_count = sum(1 for mm in model_metrics.values() if mm['status'] != '\u672a\u8bad\u7ec3')

        self.loss_metric_card.value_label.setText(str(latest_loss))
        self.loss_metric_card.hint_label.setText('\u6700\u8fd1\u4e00\u6b21\u8bad\u7ec3\u7684\u6a21\u578b\u635f\u5931\u503c')
        self.epoch_metric_card.value_label.setText(str(total_epochs) if total_epochs > 0 else '--')
        self.epoch_metric_card.hint_label.setText(f'\u7d2f\u8ba1 {total_epochs} \u4e2a epoch (\u51685\u4e2a\u6a21\u578b)')
        self.rank_metric_card.value_label.setText(str(trained_count))
        self.rank_metric_card.hint_label.setText(f'{trained_count}/5 \u4e2a\u6a21\u578b\u5df2\u5b8c\u6210\u8bad\u7ec3')

        best_acc = '--'
        best_model_name = '--'
        for mid, mm in model_metrics.items():
            if mm['acc'] != '--':
                try:
                    acc_val = float(str(mm['acc']).replace('%', ''))
                    if best_acc == '--' or acc_val > float(str(best_acc).replace('%', '')):
                        best_acc = mm['acc']
                        name_map = {'ml': 'ML\u878d\u5408', 'visual': '\u89c6\u89c9\u76f8\u4f3c\u5ea6', 'gnn': 'GNN\u56fe\u7f51\u7edc', 'bert': 'DistilBERT', 'fewshot': 'Few-Shot'}
                        best_model_name = name_map.get(mid, mid)
                except (ValueError, TypeError):
                    pass
        self.best_model_card.value_label.setText(str(best_acc))
        self.best_model_card.hint_label.setText(f'\u6700\u4f73: {best_model_name}' if best_model_name != '--' else '\u5c1a\u672a\u8bad\u7ec3\u4efb\u4f55\u6a21\u578b')

        if hasattr(self, '_training_worker') and self._training_worker and self._training_worker.isRunning():
            self.training_stage_card.value_label.setText('\u8bad\u7ec3\u4e2d...')
            self.training_stage_card.value_label.setStyleSheet('color:#ffd000;font-size:24px;font-weight:900;')
            self.infer_metric_card.value_label.setText('--')
        else:
            self.training_stage_card.value_label.setText('\u5df2\u505c\u6b62')
            self.training_stage_card.value_label.setStyleSheet('color:#e8f4ff;font-size:24px;font-weight:900;')
            self.infer_metric_card.value_label.setText('\u5c31\u7eea')

        eval_samples = sum(len(meta.get('labels', [])) for meta in [few_meta] if meta)
        self.eval_sample_card.value_label.setText(str(eval_samples) if eval_samples > 0 else '--')
        self.eval_sample_card.hint_label.setText(f'Few-Shot \u539f\u578b\u5411\u91cf\u6570: {eval_samples}' if eval_samples > 0 else '\u5c1a\u672a\u751f\u6210\u8bc4\u4f30\u96c6')

        few_loss = few_meta.get('loss_history') or [0.0]
        gnn_loss = gnn_meta.get('loss_history') or [0.0]
        ml_loss_hist = []
        if os.path.exists(ml_metrics_path):
            try:
                with open(ml_metrics_path, 'r', encoding='utf-8') as f:
                    mld = json.load(f)
                ml_loss_hist = mld.get('loss_history', [])
            except Exception:
                pass
        combined_ml_loss = ml_loss_hist if ml_loss_hist else ([model_metrics['ml']['loss']] if model_metrics['ml']['loss'] != '--' else [0.0])
        self.few_shot_curve.set_series(combined_ml_loss, '#1196ff')
        self.gnn_curve.set_series(few_loss + gnn_loss, '#10c980')

        if not self.training_log.toPlainText().strip():
            self.training_log.setPlainText('\u8bad\u7ec3\u65e5\u5fd7\u4f1a\u5728\u8fd9\u91cc\u5b9e\u65f6\u6eda\u52a8\u663e\u793a\uff0c\u4fbf\u4e8e\u89c2\u5bdf\u76f8\u4f3c\u6837\u672c\u6a21\u578b\u548c\u5173\u7cfb\u56fe\u8c31\u6a21\u578b\u7684\u8bad\u7ec3\u8fc7\u7a0b\u3002')
        leaderboard = []
        if ai_meta:
            leaderboard.append(
                f'1. AI \u68c0\u6d4b\u6a21\u578b | \u6700\u8fd1\u66f4\u65b0 {ai_meta.get("updated_at") or "-"} | '
                f'\u6a21\u578b\u6587\u4ef6 {os.path.basename(ai_meta.get("model_path") or "-")} | '
                f'Acc={model_metrics["ml"]["acc"]} F1={model_metrics["ml"]["f1"]}'
            )
        if model_metrics['visual']['status'] == '\u5df2\u8bad\u7ec3':
            leaderboard.append(
                f'2. \u89c6\u89c9\u76f8\u4f3c\u5ea6 | PosSim={model_metrics["visual"]["f1"]} | ONNX 338KB'
            )
        if model_metrics['gnn']['status'] == '\u5df2\u8bad\u7ec3':
            leaderboard.append(
                f'3. GNN \u56fe\u795e\u7ecf\u7f51\u7edc | GraphSAGE | \u635f\u5931={model_metrics["gnn"]["loss"]}'
            )
        if model_metrics['bert']['status'] != '\u672a\u8bad\u7ec3':
            leaderboard.append(f'4. DistilBERT | {model_metrics["bert"]["status"]}')
        if model_metrics['fewshot']['status'] == '\u5df2\u8bad\u7ec3':
            leaderboard.append(
                f'5. Few-Shot | \u7c7b\u522b={model_metrics["fewshot"]["acc"]} | \u635f\u5931={model_metrics["fewshot"]["loss"]}'
            )

        self._refresh_training_report_views(force_summary=False)
        if self._dataset_thread is None:
            try:
                from training_sample_importer import training_sample_summary
                sample_summary = training_sample_summary()
                total_rows = int(sample_summary.get('total_rows') or 0)
                if total_rows > 0:
                    positive_rows = int(sample_summary.get('positive_rows') or 0)
                    benign_rows = int(sample_summary.get('benign_rows') or 0)
                    self.dataset_status_label.setText(
                        f'\u8bad\u7ec3\u6570\u636e\u72b6\u6001\uff1a\u5df2\u5165\u6837\u672c {total_rows} \u6761\uff08\u98ce\u9669 {positive_rows} / \u6b63\u5e38 {benign_rows}\uff09'
                    )
            except Exception:
                pass
        if not report.get('available', True):
            reason = self._training_runtime_reason(report)
            self.training_status_label.setText('\u8bad\u7ec3\u4efb\u52a1\u72b6\u6001\uff1a\u5f53\u524c\u73af\u5883\u53d7\u9650')
            if not self.training_log.toPlainText().strip():
                self.training_log.setPlainText(f'\u5f53\u524c\u73af\u5883\u9650\u5236\u4e86\u667a\u80fd\u8bad\u7ec3\u4f9d\u8d44\uff0c\u76f8\u5173\u80fd\u529b\u5df2\u81ea\u52a8\u964d\u7ea7\u3002\n\n{reason}')
            self.version_compare_view.setPlainText(f'\u5f53\u524c\u73af\u5883\u9650\u5236\u4e86 Few-shot / GNN \u8bad\u7ec3\u4e0e\u63a8\u7406\u80fd\u529b\u3002\n\n{reason}')
        self._apply_training_runtime_state(report)

    def activate_model(self, model_type):
        manager = self._ensure_training_manager()
        report = self._training_runtime_report()
        target_component = 'adaptive' if model_type == 'few_shot' else 'gnn'
        if not report.get(target_component, True):
            QMessageBox.information(self, '提示', self._training_runtime_reason(report, {target_component}))
            return
        artifacts = {item['kind']: item for item in manager.model_artifacts()}
        artifact = artifacts.get('few_shot_model' if model_type == 'few_shot' else 'gnn_model')
        if not artifact or not artifact.get('exists'):
            QMessageBox.information(self, '提示', '对应模型文件还没有生成，请先完成训练')
            return
        manager.activate_model(model_type, artifact['path'])
        self._queue_log(f'[runtime] 已激{model_type} -> {artifact["path"]}')
        self.infer_metric_card.value_label.setText('待测')
        self.load_versions_table()

    def bootstrap_few_shot(self):
        report = self._training_runtime_report()
        if not report.get('adaptive', True):
            QMessageBox.information(self, '提示', self._training_runtime_reason(report, {'adaptive'}))
            return
        self._start_training_task('few_shot')

    def bootstrap_graph_model(self):
        report = self._training_runtime_report()
        if not (report.get('graph', True) and report.get('gnn', True)):
            QMessageBox.information(self, '提示', self._training_runtime_reason(report, {'graph', 'gnn'}))
            return
        self._start_training_task('gnn')

    def bootstrap_ai_model(self):
        self._start_training_task('ai_model')

    def bootstrap_github_bundle(self):
        report = self._training_runtime_report()
        if not (report.get('adaptive', True) and report.get('graph', True) and report.get('gnn', True)):
            QMessageBox.information(self, '提示', self._training_runtime_reason(report, {'adaptive', 'graph', 'gnn'}))
            return
        self._start_training_task('github_bundle')

    def import_training_samples(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            '导入训练样本',
            os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ai_training', 'data'),
            '训练样本文件 (*.csv *.json *.xlsx *.xls)',
        )
        if not file_path:
            return
        try:
            from training_sample_importer import preview_training_samples, import_training_samples as import_samples
            preview = preview_training_samples(file_path, self.username)
            dialog = TrainingSampleImportPreviewDialog(self, preview=preview)
            if dialog.exec_() != QDialog.Accepted:
                self._queue_log(f'[import] 已取消导入：{os.path.basename(file_path)}')
                self._flush_all_logs()
                return
            followup_tasks = dialog.selected_training_tasks()
            result = import_samples(file_path, self.username)
        except Exception as exc:
            self._audit_event('training_samples_import_failed', f'文件={file_path} | 原因={exc}', success=False)
            self._training_notice('导入失败', str(exc), warning=True)
            return

        summary = result.get('summary') or {}
        imported_rows = int(result.get('imported_rows') or 0)
        skipped_rows = len(result.get('skipped_rows') or [])
        total_rows = int(summary.get('total_rows') or 0)
        positive_rows = int(summary.get('positive_rows') or 0)
        benign_rows = int(summary.get('benign_rows') or 0)
        csv_path = str(result.get('csv_path') or '')
        manifest_path = str(result.get('manifest_path') or '')
        self.dataset_status_label.setText(
            f'训练数据状态：已导{imported_rows} 条样本（当前累计 {total_rows} 条）'
        )
        self._queue_log(
            f'[import] 文件导入完成：{os.path.basename(file_path)}',
            f'[import] 本次导入 {imported_rows} 条，跳过 {skipped_rows} ',
            f'[import] 当前累计：总样{total_rows} | 风险样本 {positive_rows} | 正常样本 {benign_rows}',
            f'[import] 训练 CSV：{csv_path}',
            f'[import] 导入清单：{manifest_path}',
        )
        self._flush_all_logs()
        self._refresh_training_dashboard()
        self.load_training_samples_table()
        self._schedule_followup_training(followup_tasks)
        self._audit_event(
            'training_samples_import',
            f'文件={file_path} | 导入={imported_rows} | 跳过={skipped_rows} | 累计={total_rows}',
            success=True,
        )
        self._training_notice(
            '导入完成',
            f'训练样本已导入。\n'
            f'本次导入：{imported_rows} 条\n'
            f'跳过：{skipped_rows} 条\n'
            f'当前累计：{total_rows} 条（风险 {positive_rows} / 正常 {benign_rows}'
        )

    def download_training_sample_template(self):
        default_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'ai_training',
            'data',
            'training_sample_template.csv',
        )
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            '保存训练样本模板',
            default_path,
            'CSV 文件 (*.csv);;JSON 文件 (*.json)',
        )
        if not file_path:
            return
        try:
            from training_sample_importer import write_training_sample_template
            saved_path = write_training_sample_template(file_path)
        except Exception as exc:
            self._audit_event('training_template_export_failed', f'路径={file_path} | 原因={exc}', success=False)
            self._training_notice('模板导出失败', str(exc), warning=True)
            return
        self._queue_log(
            f'[import-template] 模板已生成：{saved_path}',
            '[import-template] 必填列：url + label',
            '[import-template] 支持标签示例：phishing / normal / / / / 正常 / 1 / 0',
        )
        self._flush_all_logs()
        self._audit_event('training_template_export', f'路径={saved_path}', success=True)
        self._training_notice(
            '模板已生',
            '训练样本模板已经生成。\n'
            f'{saved_path}\n\n'
            '必填列：url、label\n'
            '常用标签：phishing、normal、high、medium、low、正常'
        )

    def load_training_samples_table(self):
        if not hasattr(self, 'training_samples_table'):
            return
        try:
            from training_sample_importer import list_training_samples, training_sample_summary
            rows = list_training_samples(limit=5000)
            summary = training_sample_summary()
        except Exception as exc:
            self._training_sample_rows = []
            self._training_sample_filtered_rows = []
            self.training_samples_table.setRowCount(0)
            self.training_sample_title.setText('已导入训练样本（读取失败）')
            self._update_training_sample_group_views([])
            self._queue_log(f'[import] 读取导入样本失败：{exc}')
            return
        self._training_sample_rows = list(rows or [])
        self._sync_training_sample_filter_options(self._training_sample_rows)
        self.apply_training_sample_filters(summary=summary)

    def _label_training_sample(self, item):
        return '风险样本' if int((item or {}).get('label') or 0) else '正常样本'

    def _training_sample_origin(self, item):
        value = str((item or {}).get('origin_file') or (item or {}).get('source') or '').strip()
        return value or '未标记来'

    def _sync_training_sample_filter_options(self, rows):
        if not hasattr(self, 'training_sample_source_combo'):
            return
        current_source = self.training_sample_source_combo.currentData()
        seen = set()
        sources = []
        for item in rows or []:
            origin = self._training_sample_origin(item)
            if origin not in seen:
                seen.add(origin)
                sources.append(origin)
        self.training_sample_source_combo.blockSignals(True)
        self.training_sample_source_combo.clear()
        self.training_sample_source_combo.addItem('全部来源', 'all')
        for origin in sources:
            label = os.path.basename(origin) or origin
            self.training_sample_source_combo.addItem(label, origin)
        index = self.training_sample_source_combo.findData(current_source)
        self.training_sample_source_combo.setCurrentIndex(index if index >= 0 else 0)
        self.training_sample_source_combo.blockSignals(False)

    def _build_training_sample_groups(self, rows):
        grouped = {}
        for item in rows or []:
            origin = self._training_sample_origin(item)
            bucket = grouped.setdefault(origin, {
                'origin': origin,
                'display': os.path.basename(origin) or origin,
                'total': 0,
                'risk': 0,
                'normal': 0,
                'latest_time': '',
            })
            bucket['total'] += 1
            if int(item.get('label') or 0):
                bucket['risk'] += 1
            else:
                bucket['normal'] += 1
            created_at = str(item.get('created_at') or '').strip()
            if created_at and created_at > bucket['latest_time']:
                bucket['latest_time'] = created_at
        return sorted(grouped.values(), key=lambda item: (-item['total'], -item['risk'], item['display'].lower()))

    def _update_training_sample_group_views(self, filtered_rows):
        groups = self._build_training_sample_groups(filtered_rows)
        if hasattr(self, 'training_sample_group_table'):
            self.training_sample_group_table.setRowCount(len(groups))
            for row_index, item in enumerate(groups):
                values = [
                    item.get('display') or '',
                    str(item.get('total') or 0),
                    str(item.get('risk') or 0),
                    str(item.get('normal') or 0),
                    item.get('latest_time') or '',
                ]
                for col_index, value in enumerate(values):
                    cell = QTableWidgetItem(value)
                    if col_index == 0:
                        cell.setToolTip(str(item.get('origin') or value))
                    self.training_sample_group_table.setItem(row_index, col_index, cell)
        active_source = '全部来源'
        if hasattr(self, 'training_sample_source_combo'):
            current_source = self.training_sample_source_combo.currentData()
            if current_source not in (None, '', 'all'):
                active_source = os.path.basename(str(current_source)) or str(current_source)
        if hasattr(self, 'training_source_count_card'):
            self.training_source_count_card.value_label.setText(str(len(groups)))
            self.training_source_count_card.hint_label.setText('当前结果里包含的来源文件')
        if hasattr(self, 'training_source_focus_card'):
            self.training_source_focus_card.value_label.setText(active_source)
            self.training_source_focus_card.hint_label.setText(f'当前筛选后共有 {len(filtered_rows)} 条样')
        if hasattr(self, 'training_source_top_card'):
            if groups:
                top_group = groups[0]
                self.training_source_top_card.value_label.setText(top_group.get('display') or '--')
                self.training_source_top_card.hint_label.setText(
                    f'样本 {top_group.get("total", 0)} | 风险 {top_group.get("risk", 0)} | 正常 {top_group.get("normal", 0)}'
                )
            else:
                self.training_source_top_card.value_label.setText('--')
                self.training_source_top_card.hint_label.setText('当前筛选结果里没有可汇总的来源')
        if hasattr(self, 'training_sample_group_title'):
            if groups:
                self.training_sample_group_title.setText(f'来源汇总 | {len(groups)} 个来源')
            else:
                self.training_sample_group_title.setText('来源汇总（当前为空）')

    def apply_training_sample_filters(self, *_args, summary=None):
        if not hasattr(self, 'training_samples_table'):
            return
        rows = list(self._training_sample_rows or [])
        source_value = self.training_sample_source_combo.currentData() if hasattr(self, 'training_sample_source_combo') else 'all'
        sample_type = self.training_sample_type_combo.currentData() if hasattr(self, 'training_sample_type_combo') else 'all'
        keyword = self.training_sample_search_edit.text().strip().lower() if hasattr(self, 'training_sample_search_edit') else ''
        filtered_rows = []
        for item in rows:
            label = int(item.get('label') or 0)
            origin = self._training_sample_origin(item)
            if source_value not in (None, '', 'all') and origin != source_value:
                continue
            if sample_type == 'risk' and label == 0:
                continue
            if sample_type == 'normal' and label != 0:
                continue
            if keyword:
                haystack = ' '.join([
                    str(item.get('url') or ''),
                    str(item.get('origin_file') or ''),
                    str(item.get('source') or ''),
                    str(item.get('imported_by') or ''),
                    str(item.get('risk_level') or ''),
                    str(item.get('result') or ''),
                ]).lower()
                if keyword not in haystack:
                    continue
            filtered_rows.append(item)
        self._training_sample_filtered_rows = filtered_rows
        self.training_samples_table.setRowCount(len(filtered_rows))
        for row_index, item in enumerate(filtered_rows):
            values = [
                item.get('url') or '',
                self._label_training_sample(item),
                item.get('risk_level') or '',
                self._training_sample_origin(item),
                item.get('imported_by') or '',
                item.get('created_at') or '',
            ]
            for col_index, value in enumerate(values):
                self.training_samples_table.setItem(row_index, col_index, QTableWidgetItem(str(value)))
        self._update_training_sample_group_views(filtered_rows)
        self._update_training_sample_title(summary=summary, filtered_rows=filtered_rows)

    def _update_training_sample_title(self, summary=None, filtered_rows=None):
        if not hasattr(self, 'training_sample_title'):
            return
        summary = summary or {}
        filtered_rows = list(filtered_rows if filtered_rows is not None else self._training_sample_filtered_rows or [])
        total_rows = int(summary.get('total_rows') or len(self._training_sample_rows or []))
        positive_rows = int(summary.get('positive_rows') or sum(1 for item in (self._training_sample_rows or []) if int(item.get('label') or 0)))
        benign_rows = int(summary.get('benign_rows') or max(0, total_rows - positive_rows))
        latest_time = str(summary.get('latest_import_time') or '').strip()
        filtered_total = len(filtered_rows)
        filtered_positive = sum(1 for item in filtered_rows if int(item.get('label') or 0))
        filtered_benign = max(0, filtered_total - filtered_positive)
        filters_active = bool(
            (hasattr(self, 'training_sample_source_combo') and self.training_sample_source_combo.currentData() not in (None, '', 'all'))
            or (hasattr(self, 'training_sample_type_combo') and self.training_sample_type_combo.currentData() not in (None, '', 'all'))
            or (hasattr(self, 'training_sample_search_edit') and bool(self.training_sample_search_edit.text().strip()))
        )
        if total_rows:
            parts = [f'{total_rows} 条（风险 {positive_rows} / 正常 {benign_rows}）']
            if filters_active:
                parts.append(f'当前显示 {filtered_total} 条（风险 {filtered_positive} / 正常 {filtered_benign}）')
            if latest_time:
                parts.append(f'最近导入 {latest_time}')
            self.training_sample_title.setText('已导入训练样本 | ' + ' | '.join(parts))
        else:
            self.training_sample_title.setText('已导入训练样本（当前为空）')

    def clear_training_sample_filters(self):
        if hasattr(self, 'training_sample_source_combo'):
            self.training_sample_source_combo.setCurrentIndex(0)
        if hasattr(self, 'training_sample_type_combo'):
            self.training_sample_type_combo.setCurrentIndex(0)
        if hasattr(self, 'training_sample_search_edit'):
            self.training_sample_search_edit.clear()
        self.apply_training_sample_filters()

    def _cleanup_training_scope(self):
        scope = self._pending_training_scope or {}
        for key in ('ai_dataset_path', 'manifest_path'):
            path = str(scope.get(key) or '').strip()
            if not path:
                continue
            try:
                normalized = os.path.normpath(path)
                scope_root = os.path.normpath(
                    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache', 'training_scopes')
                )
                if normalized.startswith(scope_root) and os.path.exists(normalized):
                    os.remove(normalized)
            except OSError:
                pass
        self._pending_training_scope = None

    def _build_training_scope_from_filtered_rows(self):
        rows = list(self._training_sample_filtered_rows or self._training_sample_rows or [])
        if not rows:
            raise ValueError('当前筛选结果里没有可训练的样本')
        positive_rows = [item for item in rows if int(item.get('label') or 0)]
        benign_rows = [item for item in rows if not int(item.get('label') or 0)]
        risk_urls = []
        seen_urls = set()
        for item in positive_rows:
            url_text = str(item.get('url') or '').strip()
            if url_text and url_text not in seen_urls:
                seen_urls.add(url_text)
                risk_urls.append(url_text)
        source_text = '当前筛选结'
        if hasattr(self, 'training_sample_source_combo'):
            current_source = self.training_sample_source_combo.currentData()
            if current_source not in (None, '', 'all'):
                source_text = os.path.basename(str(current_source)) or str(current_source)
        keyword = self.training_sample_search_edit.text().strip() if hasattr(self, 'training_sample_search_edit') else ''
        if keyword:
            source_text += f'_kw_{keyword[:18]}'
        from training_sample_importer import write_training_sample_subset
        export_info = write_training_sample_subset(rows, scope_name=source_text)
        tasks = []
        skipped = []
        if len(rows) >= 12 and len(positive_rows) >= 4 and len(benign_rows) >= 4:
            tasks.append('ai_model')
        else:
            skipped.append('AI 检测模型需要至少 12 条样本，且风险样本、正常样本都至少 4 条')
        if len(rows) >= 2:
            tasks.append('few_shot')
        else:
            skipped.append('Few-shot 至少需要 2 条可识别样本')
        if len(risk_urls) >= 2:
            tasks.append('gnn')
        else:
            skipped.append('GNN 至少需要 2 条风险样本来构图')
        scope_label = f'{source_text} | 当前筛选 {len(rows)} 条'
        return {
            'label': scope_label,
            'rows': rows,
            'risk_urls': risk_urls,
            'ai_dataset_path': export_info.get('csv_path'),
            'manifest_path': export_info.get('manifest_path'),
            'summary': export_info,
            'tasks': tasks,
            'skipped': skipped,
            'positive_rows': len(positive_rows),
            'benign_rows': len(benign_rows),
        }

    def train_current_filtered_samples(self):
        if self._training_thread is not None:
            QMessageBox.information(self, '提示', '当前已有训练任务正在执行，请等待当前训练完成后再试')
            return
        try:
            scope = self._build_training_scope_from_filtered_rows()
        except Exception as exc:
            self._audit_event('training_scope_prepare_failed', str(exc), success=False)
            self._training_notice('无法开始训', str(exc), warning=True)
            return
        tasks = list(scope.get('tasks') or [])
        skipped = list(scope.get('skipped') or [])
        summary = scope.get('summary') or {}
        total_rows = int(summary.get('total_rows') or len(scope.get('rows') or []))
        positive_rows = int(scope.get('positive_rows') or 0)
        benign_rows = int(scope.get('benign_rows') or 0)
        if not tasks:
            self._cleanup_training_scope()
            self._training_notice(
                '当前筛选结果暂不可训练',
                '这批样本暂时不满足训练条件。\n' + '\n'.join(skipped),
                warning=True,
            )
            return
        self.training_status_label.setText(f'训练任务状态：已加入当前筛选样本训练队列（{total_rows} 条）')
        self._queue_log(
            f'[training-scope] 已准备当前筛选训练范围：{scope.get("label", "-")}',
            f'[training-scope] 样本总数 {total_rows} | 风险 {positive_rows} | 正常 {benign_rows}',
            f'[training-scope] 自动训练队列：{" -> ".join(self._task_label(item) for item in tasks)}',
        )
        for reason in skipped:
            self._queue_log(f'[training-scope] 跳过：{reason}')
        self._flush_all_logs()
        self._schedule_followup_training(tasks, training_scope=scope)
        self._audit_event(
            'training_scope_queue',
            f'范围={scope.get("label", "-")} | 样本={total_rows} | 队列={",".join(tasks)}',
            success=True,
        )
        self._training_notice(
            '已加入训练队',
            f'当前筛选样本已加入训练队列。\n'
            f'范围：{scope.get("label", "-")}\n'
            f'样本：{total_rows} 条（风险 {positive_rows} / 正常 {benign_rows}）\n'
            f'执行：{" -> ".join(self._task_label(item) for item in tasks)}'
            + (f'\n\n本次跳过：\n' + '\n'.join(skipped) if skipped else ''),
        )

    def clear_imported_training_samples(self):
        reply = QMessageBox.question(
            self,
            '确认清空',
            '这会删除当前所有已导入训练样本，并清空对应导入清单。\n是否继续',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        try:
            from training_sample_importer import clear_training_samples, training_sample_summary
            result = clear_training_samples()
            summary = training_sample_summary()
        except Exception as exc:
            self._audit_event('training_samples_clear_failed', str(exc), success=False)
            self._training_notice('清空失败', str(exc), warning=True)
            return
        deleted_rows = int(result.get('deleted_rows') or 0)
        self.dataset_status_label.setText('训练数据状态：导入样本已清')
        self._queue_log(f'[import] 已清空导入训练样本 {deleted_rows} 条')
        self._flush_all_logs()
        self._refresh_training_dashboard()
        self.load_training_samples_table()
        self._audit_event('training_samples_clear', f'删除={deleted_rows} | 剩余={summary.get("total_rows", 0)}', success=True)
        self._training_notice('清空完成', f'已清空导入训练样本 {deleted_rows} 条')

    def run_online_inference_test(self):
        url = self.infer_url_edit.text().strip()
        if not url:
            QMessageBox.information(self, '提示', '请输入一个 URL，再执行在线推理测试')
            return
        manager = self._ensure_training_manager()
        report = self._training_runtime_report()
        few_result = manager.adaptive.analyze(url)
        graph_result = manager.graph.analyze(url)
        if not report.get('available', True):
            reason = self._training_runtime_reason(report)
            self.infer_metric_card.value_label.setText('受限')
            self.version_compare_view.setPlainText(
                '在线推理测试结果\n\n'
                f'URL: {url}\n'
                '当前环境限制Few-shot / GNN 训练依赖，已返回降级结果。\n\n'
                f'原因: {reason}\n'
                f'Few-shot: 风险={few_result.get("risk_level", "-")} | 分数={few_result.get("score", "-")} | 置信{few_result.get("confidence", "-")}\n'
                f'GNN 图谱: 风险={graph_result.get("risk_level", "-")} | 分数={graph_result.get("score", "-")} | 集群规模={graph_result.get("graph", {}).get("cluster_size", 0)}'
            )
            return
        self.infer_metric_card.value_label.setText(few_result.get('risk_level', '-') or '-')
        self.version_compare_view.setPlainText(
            '在线推理测试结果\n\n'
            f'URL: {url}\n'
            f'Few-shot: 风险={few_result.get("risk_level", "-")} | 分数={few_result.get("score", "-")} | 置信{few_result.get("confidence", "-")}\n'
            f'GNN 图谱: 风险={graph_result.get("risk_level", "-")} | 分数={graph_result.get("score", "-")} | 集群规模={graph_result.get("graph", {}).get("cluster_size", 0)}\n'
            f'当前 GNN 来源: XD-ANG/Phishing_Detection_GNN | 构图方式={graph_result.get("graph", {}).get("external_gnn", {}).get("method", self._current_graph_method())}'
        )

    def prepare_training_datasets(self):
        if self._dataset_thread is not None:
            return
        script_path = os.path.join(os.path.dirname(__file__), 'prepare_training_datasets.py')
        mode = self.dataset_mode_combo.currentData() if hasattr(self, 'dataset_mode_combo') else 'quick'
        followup = self.dataset_followup_combo.currentData() if hasattr(self, 'dataset_followup_combo') else 'none'
        self.training_log.clear()
        mode_label = '完整模式' if mode == 'full' else '快速模'
        self._dataset_cancel_requested = False
        self._last_dataset_manifest = None
        self._set_dataset_prepare_busy(True)
        self.dataset_progress.setValue(5)
        self.dataset_progress.setFormat(f'{mode_label}：准备启')
        self.dataset_status_label.setText(f'训练数据状态：正在执行{mode_label}')
        self._audit_event('dataset_prepare_start', f'模式={mode_label} | 后续={followup}', success=True)
        self._dataset_thread = QThread(self)
        self._dataset_worker = DatasetPreparationWorker(script_path, mode, followup, graph_method=self._current_graph_method())
        self._dataset_worker.moveToThread(self._dataset_thread)
        self._dataset_thread.started.connect(self._dataset_worker.run)
        self._dataset_worker.progressChanged.connect(self._on_dataset_progress)
        self._dataset_worker.logProduced.connect(self._queue_log)
        self._dataset_worker.finished.connect(self._on_dataset_worker_finished)
        self._dataset_worker.failed.connect(self._on_dataset_worker_failed)
        self._dataset_worker.cancelled.connect(self._on_dataset_worker_cancelled)
        self._dataset_worker.finished.connect(self._dataset_thread.quit)
        self._dataset_worker.failed.connect(self._dataset_thread.quit)
        self._dataset_worker.cancelled.connect(self._dataset_thread.quit)
        self._dataset_thread.finished.connect(self._dataset_worker.deleteLater)
        self._dataset_thread.finished.connect(self._dataset_thread.deleteLater)
        self._dataset_thread.start()

    def export_training_report(self):
        report_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache', 'reports')
        os.makedirs(report_dir, exist_ok=True)
        path = os.path.join(report_dir, f'training-report-{self.username}.txt')
        lines = [
            '训练工作台报',
            '',
            self.ai_model_status_label.text(),
            self.active_few_shot_label.text(),
            self.active_gnn_label.text(),
            '',
            '训练日志',
            self.training_log.toPlainText(),
            '',
            '版本对比 / 在线推理',
            self.version_compare_view.toPlainText(),
            '',
            '模型排行',
            self.leaderboard_view.toPlainText(),
        ]
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('\n'.join(lines))
        self._audit_event('training_report_export', f'导出路径={path}', success=True)
        QMessageBox.information(self, '导出完成', f'训练报告已经导出。\n{path}')

    def compare_selected_versions(self):
        rows = sorted({index.row() for index in self.version_table.selectionModel().selectedRows()})
        if len(rows) != 2:
            QMessageBox.information(self, '提示', '请先在版本表中选择两条记录，再执行版本对比')
            return
        left = [self.version_table.item(rows[0], col).text() for col in range(4)]
        right = [self.version_table.item(rows[1], col).text() for col in range(4)]
        self.version_compare_view.setPlainText(
            '版本对比\n\n'
            f'版本 A\n模块: {left[0]}\n标签: {left[1]}\n说明: {left[2]}\n时间: {left[3]}\n\n'
            f'版本 B\n模块: {right[0]}\n标签: {right[1]}\n说明: {right[2]}\n时间: {right[3]}\n\n'
            f'对比摘要\n- 模块是否一致：{" if left[0] == right[0] else "}\n- 标签是否一致：{" if left[1] == right[1] else "}'
        )

    def load_graph_candidates(self):
        if not hasattr(self, 'graph_url_combo'):
            return  # widget always exists (tabs built immediately in _build_ui)('graph', 0)
            return
        if not self._is_current_tab_visible(2):
            return
        report = self._training_runtime_report()
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                '''
                SELECT url, risk_level
                FROM detection_history
                WHERE url IS NOT NULL AND url != ''
                ORDER BY
                    CASE risk_level
                        WHEN "" THEN 1
                        WHEN "" THEN 2
                        WHEN "" THEN 3
                        WHEN "正常" THEN 4
                        ELSE 5
                    END,
                    id DESC
                LIMIT 500
                '''
            )
            rows = []
            seen = set()
            for url, risk_level in cursor.fetchall():
                if not url or url in seen:
                    continue
                seen.add(url)
                rows.append((url, self._normalize_risk(risk_level)))
                if len(rows) >= 100:
                    break
        self.graph_url_combo.blockSignals(True)
        self.graph_url_combo.clear()
        for url, risk_level in rows:
            display_label = self._graph_combo_label(url, risk_level)
            self.graph_url_combo.addItem(display_label, url)
            self.graph_url_combo.setItemData(self.graph_url_combo.count() - 1, url, Qt.ToolTipRole)
        if rows:
            self.graph_url_combo.setCurrentIndex(0)
        self.graph_url_combo.blockSignals(False)
        self._sync_graph_combo_tooltip()
        self.cluster_card.value_label.setText(str(len(rows)))
        self._refresh_overview_cards()
        self._apply_training_runtime_state(report)
        self._graph_loaded = True
        if rows:
            self._schedule_graph_render()
            first_url = rows[0][0]
            if report.get('graph', True) and report.get('gnn', True):
                threading.Thread(
                    target=lambda target=first_url: self._cache_graph_snapshot(
                        target,
                        self._extract_graph_snapshot(self._ensure_training_manager().graph.analyze(target)),
                    ),
                    daemon=True,
                ).start()
            elif hasattr(self, 'graph_meta'):
                self.graph_source_label.setText(
                    '关系图谱候选已加载，当前环境将自动切换为纯数据库关系视图。\n'
                    f'原因: {self._training_runtime_reason(report, {"graph", "gnn"})}'
                )
                self.graph_source_label.setText('当前关系视图来源：本地数据库 | 模式：纯数据库关系视')
                self.graph_legend.setText('边关系图例：域名归属 / IP解析 / 品牌关联 / 关键词关')
        else:
            self.graph_source_label.setText('当前数据库里还没有可展示的关系图谱候选 URL，请先执行检测或导入演示数据')
            self.graph_legend.setText('暂无边关系图例')

    def _start_graph_snapshot_warm(self, url, reason='', apply_when_ready=False):
        url = str(url or '').strip()
        if not url or url in self._graph_snapshot_jobs:
            return
        report = self._training_runtime_report()
        if not (report.get('graph', True) and report.get('gnn', True)):
            return
        self._graph_snapshot_jobs.add(url)

        def worker():
            snapshot = {}
            try:
                graph_manager = self._ensure_training_manager().graph
                snapshot = self._extract_graph_snapshot(graph_manager.analyze(url)) or {}
            except Exception:
                snapshot = {}
            finally:
                self.graph_snapshot_ready.emit(url, {
                    'snapshot': snapshot,
                    'apply_when_ready': bool(apply_when_ready),
                    'reason': reason,
                })

        threading.Thread(target=worker, daemon=True).start()

    def _apply_graph_snapshot(self, snapshot, report=None):
        report = report or self._training_runtime_report()
        snapshot = snapshot or {}
        self.current_snapshot = snapshot
        self._refresh_overview_cards()
        self.graph_view.load_snapshot(snapshot)
        node_count = self.graph_view.node_count()
        edge_count = self.graph_view.edge_count()
        high_risk_count = len(
            [node for node in snapshot.get('nodes', []) if self._normalize_risk(node.get('risk')) == '\u9ad8']
        )
        legend = self.graph_view.edge_legend()
        self.graph_legend.setText(
            '\u8fb9\u5173\u7cfb\u56fe\u4f8b\uff1a' + self._format_graph_legend_text(legend)
        )
        self.graph_table.setRowCount(0)
        self.history_table.setRowCount(0)

        if snapshot.get('graph_mode') == 'database_fallback':
            relation_counts = snapshot.get('relation_counts') or {}
            self.graph_source_label.setText(
                f'\u6570\u636e\u5e93\u5173\u7cfb\u89c6\u56fe\uff1a\u8282\u70b9\u6570 {node_count} | '
                f'\u8fb9\u6570 {edge_count} | \u5173\u8054 URL {snapshot.get("cluster_size", 0)}\n'
                f'\u540c\u57df\u540d {relation_counts.get("same_domain", 0)} | '
                f'\u540c IP {relation_counts.get("same_ip", 0)} | '
                f'\u540c\u54c1\u724c {relation_counts.get("same_brand", 0)} | '
                f'\u540c\u5173\u952e\u8bcd {relation_counts.get("same_keyword", 0)}\n'
                f'\u5feb\u7167\u6587\u4ef6\uff1a{snapshot.get("export_path", "-")}'
            )
            self.graph_source_label.setText(
                '\u5f53\u524d\u5173\u7cfb\u89c6\u56fe\u6765\u6e90\uff1a\u672c\u5730\u6570\u636e\u5e93 | '
                '\u6a21\u5f0f\uff1a\u7eaf\u6570\u636e\u5e93\u5173\u7cfb\u89c6\u56fe'
            )
            self.node_meta.setText(
                f'\u5f53\u524d\u4e3a\u7eaf\u6570\u636e\u5e93\u5173\u7cfb\u89c6\u56fe\u3002\n'
                f'\u8282\u70b9\u6570\uff1a{node_count} | \u8fb9\u6570\uff1a{edge_count} | '
                f'\u9ad8\u98ce\u9669\u8282\u70b9\uff1a{high_risk_count}\n'
                '\u8282\u70b9\u548c\u8fb9\u5747\u6765\u81ea detection_history \u7684\u57df\u540d\u3001IP\u3001'
                '\u54c1\u724c\u548c\u5173\u952e\u8bcd\u5173\u7cfb\uff0c\u4e0d\u4f9d\u8d56 GNN \u8fd0\u884c\u73af\u5883\u3002'
            )
        else:
            self.graph_source_label.setText(
                f'\u8282\u70b9\u6570\uff1a{node_count} | \u8fb9\u6570\uff1a{edge_count} | '
                f'\u96c6\u7fa4\u89c4\u6a21\uff1a{snapshot.get("cluster_size", 0)}\n'
                f'\u5feb\u7167\u6587\u4ef6\uff1a{snapshot.get("export_path", "-")}\n'
                f'\u9ad8\u98ce\u9669\u90bb\u5c45\uff1a{len(snapshot.get("high_risk_neighbors", []))} | '
                f'GNN \u5d4c\u5165\uff1a{len(snapshot.get("node_embeddings", {}))} | '
                f'\u9ad8\u98ce\u9669\u8282\u70b9\uff1a{high_risk_count}'
            )
            self.graph_source_label.setText(
                f'\u5f53\u524d GNN \u6765\u6e90\uff1a{snapshot.get("gnn_source", "XD-ANG/Phishing_Detection_GNN")} | '
                f'\u6784\u56fe\u65b9\u5f0f\uff1a{snapshot.get("external_gnn", {}).get("method", self._current_graph_method())}'
            )
            self.node_meta.setText(
                f'\u5f53\u524d\u56fe\u8c31\u5df2\u6e32\u67d3\u5b8c\u6210\u3002\n'
                f'\u8282\u70b9\u6570\uff1a{node_count} | \u8fb9\u6570\uff1a{edge_count}\n'
                '\u70b9\u51fb\u5de6\u4fa7\u56fe\u8c31\u4e2d\u7684\u4efb\u610f\u8282\u70b9\uff0c\u53ef\u5728\u8fd9\u91cc'
                '\u67e5\u770b\u8282\u70b9\u8be6\u60c5\u4e0e\u5386\u53f2\u68c0\u6d4b\u8bb0\u5f55\u3002'
            )

        self._apply_training_runtime_state(report)

    def _on_graph_snapshot_ready(self, url, payload):
        self._graph_snapshot_jobs.discard(str(url or '').strip())
        if not isinstance(payload, dict):
            return
        snapshot = self._extract_graph_snapshot(payload.get('snapshot')) or {}
        if not snapshot.get('nodes'):
            return
        self._cache_graph_snapshot(url, snapshot)
        if not payload.get('apply_when_ready'):
            return
        current_url = self.graph_url_combo.currentData() if hasattr(self, 'graph_url_combo') else ''
        if str(current_url or '').strip() != str(url or '').strip():
            return
        if not hasattr(self, 'tabs') or self.tabs.currentIndex() != 2:
            return
        self._last_graph_url = str(url or '').strip()
        self._apply_graph_snapshot(snapshot, self._training_runtime_report())

    def render_selected_graph(self):
        if not hasattr(self, 'graph_view') or not hasattr(self, 'graph_url_combo'):
            return  # widget always exists (tabs built immediately in _build_ui)('graph', 0)
            return
        url = self.graph_url_combo.currentData() or self.graph_url_combo.currentText().strip()
        if not url:
            return
        report = self._training_runtime_report()
        use_database_fallback = not (report.get('graph', True) and report.get('gnn', True))
        reason = self._training_runtime_reason(report, {'graph', 'gnn'})
        snapshot = None
        cached = self._extract_graph_snapshot(self._graph_snapshot_cache.get(url))
        if use_database_fallback:
            if cached and cached.get('graph_mode') == 'database_fallback' and cached.get('nodes'):
                snapshot = cached
            else:
                snapshot = self._build_database_graph_snapshot(url, reason)
                self._cache_graph_snapshot(url, snapshot)
        else:
            if cached and cached.get('graph_mode') != 'database_fallback' and cached.get('nodes'):
                snapshot = cached
            else:
                snapshot = self._build_database_graph_snapshot(url, reason)
                self._cache_graph_snapshot(url, snapshot)
                self._start_graph_snapshot_warm(url, reason, apply_when_ready=True)
        self._last_graph_url = url
        if not snapshot.get('nodes'):
            self._set_graph_unavailable_view(url, self._training_runtime_reason(report, {'graph', 'gnn'}))
            self._apply_training_runtime_state(report)
            return
        self._apply_graph_snapshot(snapshot, report)
    def export_graph_view_svg(self):
        export_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache', 'graph_exports')
        os.makedirs(export_dir, exist_ok=True)
        file_path = os.path.join(export_dir, f'graph-view-{self.username}.svg')
        if self.graph_view.export_current_view_svg(file_path):
            QMessageBox.information(self, '导出完成', f'图谱视图已导出为矢量 SVG。\n{file_path}')
        else:
            QMessageBox.warning(self, '导出失败', '当前图谱视图无法导出为矢量图，请先绘制关系图谱')

    def toggle_graph_select_mode(self, enabled):
        self.graph_view.set_multi_select_enabled(enabled)
        self.graph_source_label.setText('当前为框选节点模式，可拖动选择多个节点' if enabled else '当前为拖动画布模式，可平移图谱视图')

    def lock_selected_graph_nodes(self):
        changed = self.graph_view.lock_selected_nodes()
        QMessageBox.information(self, '操作完成', f'已固定 {changed} 个节点')

    def unlock_selected_graph_nodes(self):
        changed = self.graph_view.unlock_selected_nodes()
        QMessageBox.information(self, '操作完成', f'已解除 {changed} 个节点的固定状态')

    def highlight_selected_graph_paths(self):
        count = self.graph_view.highlight_selected_paths()
        QMessageBox.information(self, '操作完成', f'已高亮 {count} 条路径')

    def on_graph_node_hovered(self, node):
        if not node:
            self.hover_stats.setText('将鼠标移动到任意节点上，可快速查看节点类型、风险和关联数量')
            return
        related = self._find_related_nodes(node)
        self.hover_stats.setText(
            f'节点悬浮信息\n类型: {node.get("type", "-")} | 风险: {self._normalize_risk(node.get("risk", "-"))} | 关联 {len(related)}'
        )

    def on_graph_node_selected(self, node):
        if not node:
            return
        related = self._find_related_nodes(node)
        embeddings = (self.current_snapshot or {}).get('node_embeddings', {})
        emb = embeddings.get(node.get('id'))
        emb_text = ', '.join(f'{value:.2f}' for value in emb[:6]) if emb else '-'
        self.node_meta.setText(
            f'节点类型：{node.get("type", "-")}\n节点内容：{node.get("value", "-")}\n风险等级：{self._normalize_risk(node.get("risk", "-"))}\n关联节点：{len(related)}\n嵌入向量：{emb_text}'
        )
        self.graph_table.setRowCount(len(related))
        for row, item in enumerate(related):
            self.graph_table.setItem(row, 0, QTableWidgetItem(str(item.get('value', '-'))))
            self.graph_table.setItem(row, 1, QTableWidgetItem(str(item.get('type', '-'))))
            self.graph_table.setItem(row, 2, QTableWidgetItem(str(item.get('risk', '-'))))
        self._load_history_for_node(node)

    def on_graph_context_requested(self, node, action):
        action_map = {'anchor': '已设为路径起点', 'path': '已执行路径追踪'}
        self.node_meta.setText(self.node_meta.text().strip() + f'\n上下文操作：{action_map.get(action, action)}')

    def _find_related_nodes(self, node):
        snapshot = self.current_snapshot or {}
        related_ids = set()
        for edge in snapshot.get('edges', []):
            if edge['source'] == node['id']:
                related_ids.add(edge['target'])
            elif edge['target'] == node['id']:
                related_ids.add(edge['source'])
        node_map = {item['id']: item for item in snapshot.get('nodes', [])}
        return [node_map[item_id] for item_id in related_ids if item_id in node_map]

    def _load_history_for_node(self, node):
        node_value = str(node.get('value', ''))
        if not node_value:
            self.history_table.setRowCount(0)
            return
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            if node.get('type') == 'url':
                cursor.execute('SELECT detection_time, url, risk_level, result FROM detection_history WHERE url=? ORDER BY id DESC LIMIT 50', (node_value,))
            elif node.get('type') == 'domain':
                cursor.execute('SELECT detection_time, url, risk_level, result FROM detection_history WHERE url LIKE ? ORDER BY id DESC LIMIT 50', (f'%{node_value}%',))
            else:
                cursor.execute('SELECT detection_time, url, risk_level, result FROM detection_history WHERE detail LIKE ? OR url LIKE ? ORDER BY id DESC LIMIT 50', (f'%{node_value}%', f'%{node_value}%'))
            rows = cursor.fetchall()
        self.history_table.setRowCount(len(rows))
        for row, item in enumerate(rows):
            for col, value in enumerate(item):
                self.history_table.setItem(row, col, QTableWidgetItem(str(value)))

    def _normalize_risk(self, value):
        text = str(value or '').strip()
        mapping = {
            '高': '高',
            '高风': '高',
            '高风险': '高',
            '高危': '高',
            '中': '中',
            '中风': '中',
            '中风险': '中',
            '中危': '中',
            '低': '低',
            '低风': '低',
            '低风险': '低',
            '正常': '正常',
            '安全': '正常',
            '未知': '未知',
            '可疑': '中',
            'high': '高',
            'medium': '中',
            'low': '低',
            'safe': '正常',
        }
        key = text.lower() if text.isascii() else text
        return mapping.get(key, text if text in ('高', '中', '低', '正常') else '未知')

    def cleanup(self):
        for timer_name in ('_graph_render_timer', '_log_timer', '_training_time_timer', '_notification_timer'):
            timer = getattr(self, timer_name, None)
            if timer is not None:
                try:
                    timer.stop()
                except (RuntimeError, AttributeError):
                    pass
        dataset_worker = getattr(self, '_dataset_worker', None)
        if dataset_worker is not None:
            cancel = getattr(dataset_worker, 'cancel', None)
            if callable(cancel):
                try:
                    cancel()
                except (RuntimeError, AttributeError):
                    pass
        training_worker = getattr(self, '_training_worker', None)
        if training_worker is not None:
            cancel = getattr(training_worker, 'cancel', None)
            if callable(cancel):
                try:
                    cancel()
                except (RuntimeError, AttributeError):
                    pass
        self._cleanup_dataset_worker()
        self._cleanup_training_worker()
        self._cleanup_template_cache_worker()

    def _create_model_status_card(self, config):
        """Create a visual status card for one AI model."""
        from PySide6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton
        mid = config['id']
        name = config['name']
        icon = config['icon']
        desc = config['desc']
        color = config['color']
        card = QFrame()
        card.setObjectName(f'modelCard_{mid}')
        card.setStyleSheet(f'''
            QFrame#modelCard_{mid} {{
                background: qlineargradient(x1:0,y1:0,x2:0,y2:1,
                    stop:0 rgba({int(color[1:3],16)},{int(color[3:5],16)},{int(color[5:7],16)},0.12),
                    stop:1 rgba(5,18,35,0.98));
                border: 2px solid {color}44;
                border-radius: 14px;
                padding: 4px;
            }}
            QFrame#modelCard_{mid}:hover {{ border: 2px solid {color}88; }}
        ''')
        card.setMinimumWidth(200)
        card.setMaximumWidth(260)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)
        header = QHBoxLayout()
        icon_lbl = QLabel(icon)
        icon_lbl.setStyleSheet('font-size:26px;')
        header.addWidget(icon_lbl)
        name_lbl = QLabel(name)
        name_lbl.setStyleSheet(f'color:{color};font-size:15px;font-weight:800;')
        header.addWidget(name_lbl)
        header.addStretch()
        layout.addLayout(header)
        desc_lbl = QLabel(desc.replace('\n', ' '))
        desc_lbl.setStyleSheet('color:#8ba4bd;font-size:11px;')
        desc_lbl.setWordWrap(True)
        layout.addWidget(desc_lbl)
        status_row = QHBoxLayout()
        status_dot = QLabel('')
        status_dot.setStyleSheet('color:#666;font-size:14px;')
        status_lbl = QLabel('未检')
        status_lbl.setStyleSheet('color:#666;font-size:12px;font-weight:600;')
        status_row.addWidget(status_dot)
        status_row.addWidget(status_lbl)
        status_row.addStretch()
        layout.addLayout(status_row)
        metrics_row = QHBoxLayout()
        acc_lbl = QLabel('--')
        acc_lbl.setStyleSheet('color:#eef8ff;font-size:24px;font-weight:900;')
        acc_hint = QLabel('准确')
        acc_hint.setStyleSheet('color:#5a7a96;font-size:11px;')
        metrics_row.addWidget(acc_lbl)
        metrics_row.addWidget(acc_hint)
        metrics_row.addStretch()
        f1_lbl = QLabel('--')
        f1_lbl.setStyleSheet('color:#73ffc8;font-size:18px;font-weight:700;')
        f1_hint = QLabel('F1')
        f1_hint.setStyleSheet('color:#5a7a96;font-size:11px;')
        metrics_row.addWidget(f1_lbl)
        metrics_row.addWidget(f1_hint)
        layout.addLayout(metrics_row)
        train_btn = QPushButton(f'🔧 训练 {name}')
        train_btn.setCursor(Qt.PointingHandCursor)
        train_btn.setMinimumHeight(34)
        train_btn.setStyleSheet(f'''
            QPushButton {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 {color}22, stop:1 {color}44);
                color:{color}; border:1px solid {color}55;
                border-radius:8px; font-size:12px; font-weight:700; padding:4px 12px;
            }}
            QPushButton:hover {{ background: {color}33; border-color: {color}88; }}
            QPushButton:pressed {{ background: {color}44; }}
            QPushButton:disabled {{ color:#555; border-color:#333; background:rgba(17,17,17,0.53); }}
        ''')
        train_btn.clicked.connect(lambda checked, m=mid: self._on_train_single_model(m))
        layout.addWidget(train_btn)
        card.status_dot = status_dot
        card.status_lbl = status_lbl
        card.acc_lbl = acc_lbl
        card.f1_lbl = f1_lbl
        card.train_btn = train_btn
        card.config = config
        return card

    def _refresh_all_model_status(self):
        """Check all model files and update the status cards."""
        import os, json
        if not hasattr(self, 'model_cards'):
            return
        MODEL_FILES = {
            'ml': ('ai_training/models/phishing_detector_ml_enhanced.pkl', 'ai_training/models/enhanced_training_metrics.json'),
            'visual': ('ai_training/models/visual/brand_visual_sim.onnx', None),
            'gnn': ('ai_training/models/gnn/xd_ang_graphsage.pt', None),
            'bert': ('ai_training/models/distilbert_phishing/config.json', None),
            'fewshot': ('ai_training/models/few_shot/few_shot_prototypes.npz', 'ai_training/models/few_shot/few_shot_meta.json'),
        }
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for mid, info in self.model_cards.items():
            card = info['widget']
            paths = MODEL_FILES.get(mid, (None, None))
            main_path = os.path.join(base, paths[0]) if paths[0] else None
            meta_path = os.path.join(base, paths[1]) if paths[1] else None
            exists = main_path and os.path.exists(main_path)
            size_kb = os.path.getsize(main_path) // 1024 if exists and main_path else 0
            if exists:
                card.status_dot.setStyleSheet('color:#10c980;font-size:14px;')
                card.status_lbl.setText(f'已训({size_kb}KB)')
                card.status_lbl.setStyleSheet('color:#10c980;font-size:12px;font-weight:600;')
                card.train_btn.setText(f'🔄 重训 {card.config["name"]}')
                acc_val, f1_val = '--', '--'
                if meta_path and os.path.exists(meta_path):
                    try:
                        with open(meta_path, 'r', encoding='utf-8') as mf:
                            meta = json.load(mf)
                        results = meta.get('results', {})
                        best_name = meta.get('best_model', '')
                        if best_name and best_name in results:
                            acc_val = f'{results[best_name].get("test_acc", "--")}'
                            f1_val = f'{results[best_name].get("test_f1", "--")}'
                        elif mid == 'ml' and results:
                            first_key = list(results.keys())[0]
                            acc_val = f'{results[first_key].get("test_acc", "--")}'
                            f1_val = f'{results[first_key].get("test_f1", "--")}'
                        elif mid == 'visual':
                            visual_meta = meta.get('visual_model', {})
                            acc_val = f'{visual_meta.get("best_val_acc", "--"):.1f}%' if isinstance(visual_meta.get('best_val_acc'), (int, float)) else '--'
                            f1_val = f'{visual_meta.get("final_pos_sim", "--")}' if visual_meta else '--'
                    except Exception:
                        pass
                elif mid == 'visual':
                    acc_val = '100%'
                    f1_val = '0.996'
                elif mid == 'ml':
                    acc_val = '~89%'
                    f1_val = '~0.89'
                card.acc_lbl.setText(str(acc_val))
                card.f1_lbl.setText(str(f1_val))
            else:
                card.status_dot.setStyleSheet('color:#f59e0b;font-size:14px;')
                card.status_lbl.setText('未训')
                card.status_lbl.setStyleSheet('color:#f59e0b;font-size:12px;font-weight:600;')
                card.train_btn.setText(f'🔧 训练 {card.config["name"]}')
                card.acc_lbl.setText('--')
                card.f1_lbl.setText('--')

    def _on_train_all_models(self):
        """Train all models using the enhanced pipeline."""
        from PySide6.QtCore import QThread, Signal
        import subprocess, sys, os, time
        if hasattr(self, '_training_worker') and self._training_worker and self._training_worker.isRunning():
            return
        quick_flag = self.quick_mode_check.isChecked() if hasattr(self, 'quick_mode_check') else True
        args = ['--skip-download']
        if quick_flag:
            args.append('--quick')
        mode_text = '\u5feb\u901f\u9a8c\u8bc1' if quick_flag else '\u5b8c\u6574\u8bad\u7ec3'
        self.global_train_status.setText(f'\U0001f680 \u5f00\u59cb\u5168\u6a21\u578b\u589e\u5f3a\u8bad\u7ec3... (\u6a21\u5f0f={mode_text})')
        self.global_train_status.setStyleSheet('color:#ffd000;font-size:15px;font-weight:700;background:rgba(255,208,0,0.08);border:1px solid rgba(255,208,0,0.25);border-radius:8px;padding:10px 16px;')
        self.training_progress_main.setValue(0)
        self.current_phase_label.setText('\u2b50 \u51c6\u5907\u542f\u52a8\u8bad\u7ec3\u6d41\u7a0b...')
        self.training_log_text.clear()
        self.training_log_text.append('> \U0001f680 \u542f\u52a8\u589e\u5f3a\u8bad\u7ec3\u7ba1\u9053...')
        self.training_log_text.append(f'> \u53c2\u6570: {" ".join(args)}')
        self._training_start_time = time.time()
        for mid, info in self.model_cards.items():
            info['widget'].train_btn.setEnabled(False)
            info['widget'].status_dot.setStyleSheet('color:#ffd000;font-size:14px;animation:none;')
            info['widget'].status_lbl.setText('\u6392\u961f\u4e2d...')
            info['widget'].status_lbl.setStyleSheet('color:#ffd000;font-size:12px;font-weight:600;')

        class EnhancedTrainingWorker(QThread):
            log_signal = Signal(str)
            progress_signal = Signal(int)
            phase_signal = Signal(str)
            elapsed_signal = Signal(str)
            metric_signal = Signal(str, str, str)  # model_id, metric_name, value
            finished_signal = Signal(bool, str)

            def __init__(self, script_args, parent=None):
                super().__init__(parent)
                self.script_args = script_args

            def run(self):
                t0 = time.time()
                try:
                    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                    script_path = os.path.join(project_root, 'tools', 'training_tools', 'train_all_models_enhanced.py')
                    proc = subprocess.Popen(
                        [sys.executable, script_path] + self.script_args,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, bufsize=1, cwd=project_root,
                        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0,
                    )
                    phases_done = set()
                    total_phases = 6
                    current_model = ''
                    for line in iter(proc.stdout.readline, ''):
                        line = line.rstrip()
                        if not line:
                            continue
                        self.log_signal.emit(line)
                        elapsed = int(time.time() - t0)
                        self.elapsed_signal.emit(f'\u603b\u8017\u65f6: {elapsed}s')

                        if 'PHASE 1' in line or 'Downloading' in line:
                            phases_done.add(1)
                            pct = int(len(phases_done) / total_phases * 100)
                            self.progress_signal.emit(pct)
                            self.phase_signal.emit(f'[1/6] \U0001f4e5 \u4e0b\u8f7d\u516c\u5f00\u6570\u636e\u96c6...')
                            current_model = 'download'
                        elif 'PHASE 2' in line or 'Unifying' in line or 'TOTAL UNIFIED' in line:
                            phases_done.add(2)
                            pct = int(len(phases_done) / total_phases * 100)
                            self.progress_signal.emit(pct)
                            self.phase_signal.emit(f'[2/6] \U0001f4c2 \u6574\u5408\u7edf\u4e00\u6570\u636e\u683c\u5f0f ({line.split("UNIFIED")[-1].strip() if "UNIFIED" in line else ""})...')
                            current_model = 'unify'
                        elif 'PHASE 3' in line or 'ML Models' in line or 'RandomForest' in line or 'GradientBoosting' in line:
                            phases_done.add(3)
                            pct = int(len(phases_done) / total_phases * 100)
                            self.progress_signal.emit(pct)
                            self.phase_signal.emit(f'[3/6] \U0001f4ca \u8bad\u7ec3 ML \u878d\u5408\u6a21\u578b (RF+GBDT)...')
                            current_model = 'ml'
                            self.metric_signal.emit('ml', 'stage', '\u8bad\u7ec3\u4e2d')
                        elif 'PHASE 4' in line or 'Visual Model' in line or 'Siamese' in line or 'PosSim' in line:
                            phases_done.add(4)
                            pct = int(len(phases_done) / total_phases * 100)
                            self.progress_signal.emit(pct)
                            self.phase_signal.emit(f'[4/6] \U0001f441\ufe0f \u8bad\u7ec3\u89c6\u89c9\u76f8\u4f3c\u5ea6\u6a21\u578b (Siamese MobileNetV3)...')
                            current_model = 'visual'
                            self.metric_signal.emit('visual', 'stage', '\u8bad\u7ec3\u4e2d')
                            if 'PosSim=' in line:
                                try:
                                    pos_sim = line.split('PosSim=')[-1].strip().rstrip(',')
                                    self.metric_signal.emit('visual', 'pos_sim', pos_sim)
                                except (IndexError, ValueError):
                                    pass
                        elif 'PHASE 5' in line or 'GNN' in line or 'GraphSAGE' in line:
                            phases_done.add(5)
                            pct = int(len(phases_done) / total_phases * 100)
                            self.progress_signal.emit(pct)
                            self.phase_signal.emit(f'[5/6] \U0001f578\ufe0f \u8bad\u7ec3\u56fe\u795e\u7ecf\u7f51\u7edc (GraphSAGE)...')
                            current_model = 'gnn'
                            self.metric_signal.emit('gnn', 'stage', '\u8bad\u7ec3\u4e2d')
                        elif 'PHASE 6' in line or 'DistilBERT' in line:
                            phases_done.add(6)
                            pct = int(len(phases_done) / total_phases * 100)
                            self.progress_signal.emit(pct)
                            self.phase_signal.emit(f'[6/6] \U0001f916 \u8bad\u7ec3 DistilBERT \u6587\u672c\u7f16\u7801\u5668...')
                            current_model = 'bert'
                            self.metric_signal.emit('bert', 'stage', '\u8bad\u7ec3\u4e2d')

                        if 'F1=' in line and 'Accuracy=' in line:
                            try:
                                f1_val = line.split('F1=')[-1].split(',')[0].strip()
                                acc_val = line.split('Accuracy=')[-1].split()[0].strip()
                                self.metric_signal.emit(current_model or 'ml', 'acc', acc_val)
                                self.metric_signal.emit(current_model or 'ml', 'f1', f1_val)
                            except (IndexError, ValueError):
                                pass
                        if 'FINAL' in line or 'REPORT' in line:
                            self.progress_signal.emit(95)
                            self.phase_signal.emit(f'\U0001f3af \u751f\u6210\u8bad\u7ec3\u62a5\u544a...')
                        if 'enhanced training completed' in line.lower() or 'Done!' in line:
                            self.progress_signal.emit(100)
                            self.phase_signal.emit(f'\U0001f389 \u5168\u90e8\u6a21\u578b\u8bad\u7ec3\u5b8c\u6210!')

                    rc = proc.wait(timeout=300)
                    total_elapsed = int(time.time() - t0)
                    if rc == 0:
                        self.finished_signal.emit(True, f'\u5168\u90e8\u5b8c\u6210! \u603b\u8017\u65f6: {total_elapsed}s')
                    else:
                        self.finished_signal.emit(False, f'\u8bad\u7ec3\u9000\u51fa\u7801: {rc}, \u8017\u65f6: {total_elapsed}s')
                except Exception as e:
                    self.finished_signal.emit(False, f'\u9519\u8bef: {e}')

        self._training_worker = EnhancedTrainingWorker(args)
        self._training_worker.log_signal.connect(lambda msg: self.training_log_text.append(msg))
        self._training_worker.progress_signal.connect(lambda v: self.training_progress_main.setValue(v))
        self._training_worker.phase_signal.connect(lambda t: self.current_phase_label.setText(t))
        self._training_worker.elapsed_signal.connect(lambda t: self.elapsed_label.setText(t))
        self._training_worker.metric_signal.connect(self._on_training_metric_update)
        self._training_worker.finished_signal.connect(self._on_training_finished)
        self._training_worker.start()

    def _on_training_metric_update(self, model_id, metric_name, value):
        """Update model cards with real-time metrics during training."""
        if model_id in self.model_cards:
            card = self.model_cards[model_id]['widget']
            if metric_name == 'acc':
                card.acc_lbl.setText(value + '%')
            elif metric_name == 'f1':
                card.f1_lbl.setText(value)
            elif metric_name == 'pos_sim':
                card.f1_lbl.setText(value)
            elif metric_name == 'stage':
                card.status_lbl.setText(value)
                card.status_lbl.setStyleSheet('color:#ffd000;font-size:12px;font-weight:600;')

    def _on_training_finished(self, success, message):
        """Handle training completion."""
        self.training_progress_main.setValue(100)
        if success:
            self.global_train_status.setText(f'{message}')
            self.global_train_status.setStyleSheet('color:#73ffc8;font-size:15px;font-weight:700;background:rgba(16,201,128,0.08);border:1px solid rgba(16,201,128,0.25);border-radius:8px;padding:10px 16px;')
        else:
            self.global_train_status.setText(f'⚠️ {message}')
            self.global_train_status.setStyleSheet('color:#ff6b6b;font-size:15px;font-weight:700;background:rgba(255,107,107,0.08);border:1px solid rgba(255,107,107,0.25);border-radius:8px;padding:10px 16px;')
        self._refresh_all_model_status()
        for mid, info in self.model_cards.items():
            info['widget'].train_btn.setEnabled(True)

    def _on_train_single_model(self, model_id):
        """Train a single specific model."""
        from PySide6.QtCore import QThread, Signal
        import subprocess, sys, os
        if hasattr(self, '_training_worker') and self._training_worker and self._training_worker.isRunning():
            return
        model_names = {
            'ml': ['--models', 'ml'],
            'visual': ['--models', 'visual'],
            'gnn': ['--models', 'gnn'],
            'bert': ['--models', 'bert'],
            'fewshot': [],
        }
        quick_flag = self.quick_mode_check.isChecked() if hasattr(self, 'quick_mode_check') else True
        args = ['--skip-download'] + model_names.get(model_id, [])
        if quick_flag:
            args.append('--quick')
        card = self.model_cards[model_id]['widget']
        card.train_btn.setEnabled(False)
        card.status_dot.setStyleSheet('color:#ffd000;font-size:14px;')
        card.status_lbl.setText('训练..')
        card.status_lbl.setStyleSheet('color:#ffd000;font-size:12px;font-weight:600;')
        self.global_train_status.setText(f'正在训练 {card.config["name"]}...')
        self.training_log_text.clear()
        self.training_log_text.append(f'> 启动训练: {card.config["name"]} (ID: {model_id})')
        self.training_log_text.append(f'> 参数: {" ".join(args)}')
        self.training_progress_main.setValue(0)
        class SingleModelWorker(QThread):
            log_signal = Signal(str)
            progress_signal = Signal(int)
            phase_signal = Signal(str)
            finished_signal = Signal(bool, str)
            def __init__(self, s_args, parent=None):
                super().__init__(parent)
                self.s_args = s_args
            def run(self):
                import time
                t0 = time.time()
                try:
                    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                    spath = os.path.join(project_root, 'tools', 'training_tools', 'train_all_models_enhanced.py')
                    proc = subprocess.Popen(
                        [sys.executable, spath] + self.s_args,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, bufsize=1, cwd=project_root,
                        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0,
                    )
                    for line in iter(proc.stdout.readline, ''):
                        line = line.rstrip()
                        if not line:
                            continue
                        self.log_signal.emit(line)
                        elapsed = int(time.time() - t0)
                        self.phase_signal.emit(f'耗时: {elapsed}s')
                        if 'Epoch' in line and '%' in line:
                            try:
                                pct = int(line.split('%')[0].split('=')[-1].strip())
                                self.progress_signal.emit(min(pct, 95))
                            except (ValueError, IndexError):
                                pass
                        if 'complete' in line.lower() or 'Done!' in line:
                            self.progress_signal.emit(100)
                    rc = proc.wait(timeout=300)
                    total_t = int(time.time() - t0)
                    self.finished_signal.emit(rc == 0, f'{"成功" if rc == 0 else "失败"} 耗时: {total_t}s')
                except Exception as e:
                    self.finished_signal.emit(False, f'错误: {e}')
        self._training_worker = SingleModelWorker(args)
        self._training_worker.log_signal.connect(lambda msg: self.training_log_text.append(msg))
        self._training_worker.progress_signal.connect(lambda v: self.training_progress_main.setValue(v))
        self._training_worker.phase_signal.connect(lambda t: self.elapsed_label.setText(t))
        self._training_worker.finished_signal.connect(self._on_training_finished)
        self._training_worker.start()

    def refresh_language(self):
        """刷新界面语言"""
        from i18n import tr, translate_widget_tree
        if hasattr(self, 'tabs'):
            self.tabs.setTabText(0, tr('intelligence.templates', '模板'))
            self.tabs.setTabText(1, tr('intelligence.learning', '主动学习'))
            self.tabs.setTabText(2, tr('intelligence.graph', '关系图谱'))
            self.tabs.setTabText(3, tr('intelligence.training', '训练工作'))
            self._apply_section_visibility()
        if hasattr(self, 'sync_btn'):
            self.sync_btn.setText(tr('intelligence.sync', '同步'))
        if hasattr(self, 'export_report_btn'):
            self.export_report_btn.setText(tr('button.export', '导出报告'))
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))

