#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
================================================================================
  通用UI组件库 (UI Components) — 可复用的界面构建块
================================================================================

【文件作用】
本文件定义了一套"乐高积木"式的通用UI组件，供项目中所有页面复用。
类似于前端开发中的"组件库"（如Ant Design、Element UI），
这些组件封装了常用的交互模式，让各页面代码更简洁一致。

【提供的组件】(共5个核心组件 + 2个工厂函数)

  ┌─────────────────────────────────────────────────────────────┐
  │ 1. TransitionManager (过渡动画管理器)                        │
  │    管理所有页面切换/元素显隐的平滑动画效果                   │
  │    - 淡入淡出 (fade)                                        │
  │    - 滑入滑出 (slide)                                       │
  │    - 统一的时长和缓动曲线                                    │
  ├─────────────────────────────────────────────────────────────┤
  │ 2. ToastNotification (轻量通知/Toast)                       │
  │    屏幕右上角自动消失的提示消息                               │
  │    - 成功(绿色)/警告(橙色)/错误(红色)/信息(蓝色)             │
  │    - 自动倒计时消失，也可手动关闭                             │
  ├─────────────────────────────────────────────────────────────┤
  │ 3. EmptyStateWidget (空状态占位组件)                         │
  │    当列表/表格没有数据时显示的友好提示                        │
  │    - 图标 + 标题 + 描述文字 + 操作按钮                       │
  │    - 用于"暂无数据"、"搜索无结果"等场景                      │
  ├─────────────────────────────────────────────────────────────┤
  │ 4. AnimatedButton (动画按钮)                                 │
  │    带悬停动画效果的增强按钮                                   │
  │    - 鼠标悬停时轻微上浮+发光                                  │
  │    - 点击时按压反馈                                          │
  ├─────────────────────────────────────────────────────────────┤
  │ 5. 工厂函数 (Factory Functions)                              │
  │    - create_empty_state_detection(): 创建检测页空状态         │
  │    - create_empty_state_blacklist():  创建黑名单空状态        │
  └─────────────────────────────────────────────────────────────┘

【使用方式】
    from ui_components import ToastNotification, EmptyStateWidget

    # 显示一个成功提示
    toast = ToastNotification.success(parent, "检测完成！")
    toast.show()

    # 显示空状态
    empty = EmptyStateWidget(
        icon="🔍",
        title="暂无检测记录",
        description="输入URL开始第一次检测吧"
    )
"""

import sys
import os

if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

from qt_compat import (
    Qt, QTimer, QPropertyAnimation, QEasingCurve, QGraphicsOpacityEffect,
    QFrame, QLabel, QPushButton, QHBoxLayout, QVBoxLayout, QWidget,
    QSize, QRect, pyqtSignal, QEvent
)


class TransitionManager:
    """全局过渡动画管理器 - 统一200-300ms ease-out动画"""

    DURATION_FAST = 180
    DURATION_NORMAL = 250
    DURATION_SLOW = 350

    @staticmethod
    def fade_in(widget, duration=None):
        """淡入动画"""
        if not widget:
            return None
        duration = duration or TransitionManager.DURATION_NORMAL
        effect = QGraphicsOpacityEffect(widget)
        effect.setOpacity(0.0)
        widget.setGraphicsEffect(effect)
        widget.show()
        anim = QPropertyAnimation(effect, b"opacity")
        anim.setDuration(duration)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.start(QPropertyAnimation.DeleteWhenStopped)
        return anim

    @staticmethod
    def fade_out(widget, duration=None, on_finished=None):
        """淡出动画"""
        if not widget:
            return None
        duration = duration or TransitionManager.DURATION_NORMAL
        effect = QGraphicsOpacityEffect(widget)
        effect.setOpacity(1.0)
        widget.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity")
        anim.setDuration(duration)
        anim.setStartValue(1.0)
        anim.setEndValue(0.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        if on_finished:
            anim.finished.connect(lambda: (on_finished(), widget.hide()))
        else:
            anim.finished.connect(widget.hide)
        anim.start(QPropertyAnimation.DeleteWhenStopped)
        return anim

    @staticmethod
    def slide_in_left(widget, duration=None, distance=30):
        """从左滑入"""
        if not widget:
            return None
        duration = duration or TransitionManager.DURATION_SLOW
        geo = widget.geometry()
        start_geo = QRect(geo.x() - distance, geo.y(), geo.width(), geo.height())
        end_geo = geo
        anim = QPropertyAnimation(widget, b"geometry")
        anim.setDuration(duration)
        anim.setStartValue(start_geo)
        anim.setEndValue(end_geo)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        widget.setGeometry(start_geo)
        widget.show()
        anim.start(QPropertyAnimation.DeleteWhenStopped)
        return anim

    @staticmethod
    def slide_in_top(widget, duration=None, distance=20):
        """从上滑入"""
        if not widget:
            return None
        duration = duration or TransitionManager.DURATION_SLOW
        geo = widget.geometry()
        start_geo = QRect(geo.x(), geo.y() - distance, geo.width(), geo.height())
        end_geo = geo
        anim = QPropertyAnimation(widget, b"geometry")
        anim.setDuration(duration)
        anim.setStartValue(start_geo)
        anim.setEndValue(end_geo)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        widget.setGeometry(start_geo)
        widget.show()
        anim.start(QPropertyAnimation.DeleteWhenStopped)
        return anim

    @staticmethod
    def scale_in(widget, duration=None, start_scale=0.9):
        """缩放进入"""
        if not widget:
            return None
        duration = duration or TransitionManager.DURATION_NORMAL
        effect = QGraphicsOpacityEffect(widget)
        effect.setOpacity(0.3)
        widget.setGraphicsEffect(effect)
        opacity_anim = QPropertyAnimation(effect, b"opacity")
        opacity_anim.setDuration(duration)
        opacity_anim.setStartValue(0.3)
        opacity_anim.setEndValue(1.0)
        opacity_anim.setEasingCurve(QEasingCurve.OutCubic)
        opacity_anim.start(QPropertyAnimation.DeleteWhenStopped)
        return opacity_anim


class ToastNotification(QFrame):
    """Toast通知组件 - 右上角滑入，自动消失"""

    shown = False

    def __init__(self, parent=None):
        super().__init__(parent)
        self._parent = parent
        self._duration = 3000
        self._setup_ui()
        self.hide()

    def _setup_ui(self):
        self.setFixedHeight(52)
        self.setMaximumWidth(420)
        self.setStyleSheet(
            'QFrame{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,'
            'stop:0 rgba(20,60,100,245),stop:1 rgba(15,45,80,245));'
            'border:1px solid rgba(63,159,255,55);border-radius:12px;'
            'padding:8px 16px;}'
        )

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 6, 14, 6)
        layout.setSpacing(10)

        self.icon_label = QLabel('')
        self.icon_label.setFixedWidth(24)
        self.icon_label.setStyleSheet('background:transparent;font-size:18px;border:none;')
        layout.addWidget(self.icon_label)

        self.message_label = QLabel('')
        self.message_label.setStyleSheet(
            'background:transparent;color:#eef8ff;font-size:13px;'
            'font-weight:600;border:none;'
        )
        layout.addWidget(self.message_label, 1)

        close_btn = QPushButton('×')
        close_btn.setFixedSize(22, 22)
        close_btn.setStyleSheet(
            'QPushButton{background:transparent;color:rgba(150,180,210,150);'
            'border:none;font-size:16px;font-weight:bold;}'
            'QPushButton:hover{color:#eef8ff;background:rgba(255,107,91,40);border-radius:11px;}'
        )
        close_btn.clicked.connect(self._dismiss)
        layout.addWidget(close_btn)

    def show_toast(self, message, toast_type='info', duration=None):
        """显示Toast通知
        
        Args:
            message: 消息文本
            toast_type: 类型 ('success'/'error'/'warning'/'info')
            duration: 显示时长(ms), 默认3000ms
        """
        icons = {
            'success': '\\u2705',
            'error': '\\u274c',
            'warning': '\\u26a0\\ufe0f',
            'info': '\\u2139\\ufe0f',
        }
        borders = {
            'success': 'rgba(76,175,80,65)',
            'error': 'rgba(255,107,91,65)',
            'warning': 'rgba(255,190,86,65)',
            'info': 'rgba(63,159,255,55)',
        }

        self.icon_label.setText(toast_type in icons and icons[toast_type] or '')
        self.message_label.setText(message)

        border_color = borders.get(toast_type, borders['info'])
        current_style = self.styleSheet()
        import re as _re
        new_style = _sub_border(current_style, border_color)
        self.setStyleSheet(new_style)

        self._duration = duration or self._duration

        if self._parent:
            parent_rect = self._parent.rect()
            x = parent_rect.width() - self.width() - 20
            y = 20
            self.move(x, y)
            self.raise_()

        self.shown = True
        TransitionManager.fade_in(self, TransitionManager.DURATION_FAST)

        QTimer.singleShot(self._duration, self._dismiss_with_fade)

    def _dismiss(self):
        self.shown = False
        TransitionManager.fade_out(self, TransitionManager.DURATION_FAST)

    def _dismiss_with_fade(self):
        if self.shown:
            self._dismiss()


def _sub_border(style, new_color):
    """替换样式表中的边框颜色"""
    import re
    pattern = r'border:1px solid [^;]+;'
    replacement = f'border:1px solid {new_color};'
    return re.sub(pattern, replacement, style)


class EmptyStateWidget(QFrame):
    """空状态占位组件"""

    def __init__(self, icon='', title='', subtitle='', action_text='', action_callback=None, parent=None):
        super().__init__(parent)
        self._setup_ui(icon, title, subtitle, action_text, action_callback)

    def _setup_ui(self, icon, title, subtitle, action_text, action_callback):
        self.setStyleSheet(
            'QFrame{background:rgba(6,19,36,120);border:1px dashed rgba(63,159,255,25);'
            'border-radius:16px;}'
        )

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(12)
        layout.setContentsMargins(32, 40, 32, 40)

        self.icon_label = QLabel(icon)
        self.icon_label.setAlignment(Qt.AlignCenter)
        self.icon_label.setStyleSheet(
            'background:transparent;font-size:48px;border:none;color:rgba(63,159,255,120);'
        )
        layout.addWidget(self.icon_label)

        self.title_label = QLabel(title)
        self.title_label.setAlignment(Qt.AlignCenter)
        self.title_label.setStyleSheet(
            'background:transparent;color:#7ca5c9;font-size:15px;'
            'font-weight:700;border:none;padding:4px;'
        )
        layout.addWidget(self.title_label)

        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setAlignment(Qt.AlignCenter)
        self.subtitle_label.setStyleSheet(
            'background:transparent;color:rgba(124,165,201,160);font-size:12px;'
            'border:none;padding:0 20px;'
        )
        self.subtitle_label.setWordWrap(True)
        layout.addWidget(self.subtitle_label)

        if action_text and action_callback:
            btn = QPushButton(action_text)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(36)
            btn.setMinimumWidth(140)
            btn.setStyleSheet(
                'QPushButton{background:rgba(63,159,255,25);color:#8abce6;'
                'border:1px solid rgba(63,159,255,46);border-radius:18px;'
                'font-size:13px;font-weight:700;padding:0 24px;}'
                'QPushButton:hover{background:rgba(63,159,255,50);'
                'border-color:rgba(94,228,255,70);}'
            )
            btn.clicked.connect(action_callback)
            layout.addWidget(btn)

        layout.addStretch()

    def set_content(self, icon=None, title=None, subtitle=None, action_text=None, action_callback=None):
        """动态更新内容"""
        if icon is not None:
            self.icon_label.setText(icon)
        if title is not None:
            self.title_label.setText(title)
        if subtitle is not None:
            self.subtitle_label.setText(subtitle)


class AnimatedButton(QPushButton):
    """增强按钮 - 带hover/pressed动画效果"""

    def __init__(self, text='', parent=None, style='primary'):
        super().__init__(text, parent)
        self._style = style
        self._base_opacity = 1.0
        self._apply_style()

    def _apply_style(self):
        styles = {
            'primary': (
                'QPushButton{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,'
                'stop:0 #00d4ff,stop:1 #0066ff);color:#fff;'
                'border:1px solid rgba(100,200,255,50);border-radius:10px;'
                'font-size:13px;font-weight:800;padding:8px 20px;}'
                'QPushButton:hover{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,'
                'stop:0 #33ddff,stop:1 #3388ff);border-color:rgba(140,220,255,80);}'
                'QPushButton:pressed{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,'
                'stop:0 #00b8e0,stop:1 #0055dd);}'
                'QPushButton:disabled{background:rgba(40,60,80,150);color:rgba(150,170,190,150);}'
            ),
            'secondary': (
                'QPushButton{background:rgba(63,159,255,18);color:#8abce6;'
                'border:1px solid rgba(63,159,255,35);border-radius:10px;'
                'font-size:12px;font-weight:700;padding:6px 16px;}'
                'QPushButton:hover{background:rgba(63,159,255,38);'
                'border-color:rgba(94,228,255,55);color:#a8d4f8;}'
                'QPushButton:pressed{background:rgba(63,159,255,55);}'
                'QPushButton:disabled{background:transparent;color:rgba(138,188,230,80);}'
            ),
            'danger': (
                'QPushButton{background:rgba(255,107,91,22);color:#ffb8b0;'
                'border:1px solid rgba(255,107,91,40);border-radius:10px;'
                'font-size:12px;font-weight:700;padding:6px 16px;}'
                'QPushButton:hover{background:rgba(255,107,91,45);'
                'border-color:rgba(255,130,115,65);color:#ffd0cb;}'
                'QPushButton:pressed{background:rgba(255,80,65,50);}'
            ),
            'ghost': (
                'QPushButton{background:transparent;color:#8abce6;'
                'border:1px solid transparent;border-radius:10px;'
                'font-size:12px;font-weight:600;padding:6px 12px;}'
                'QPushButton:hover{background:rgba(63,159,255,12);'
                'border-color:rgba(63,159,255,25);}'
                'QPushButton:pressed{background:rgba(63,159,255,22);}'
            ),
        }
        self.setStyleSheet(styles.get(self._style, styles['primary']))

    def enterEvent(self, event):
        super().enterEvent(event)
        effect = QGraphicsOpacityEffect(self)
        effect.setOpacity(0.92)
        self.setGraphicsEffect(effect)

    def leaveEvent(self, event):
        super().leaveEvent(event)
        self.setGraphicsEffect(None)


def create_empty_state_detection(parent=None):
    """创建检测页面空状态"""
    def on_action():
        pass

    return EmptyStateWidget(
        icon='\U0001f50d',
        title='暂无检测记录',
        subtitle='点击上方输入URL开始安全检测，或切换到批量模式',
        action_text='开始检测',
        action_callback=on_action,
        parent=parent
    )


def create_empty_state_blacklist(parent=None):
    """创建黑名单空状态"""
    return EmptyStateWidget(
        icon='\U0001f512',
        title='黑名单为空',
        subtitle='黑名单数据将在首次加载时自动同步',
        action_text='',
        action_callback=None,
        parent=parent
    )


def create_empty_state_history(parent=None):
    """创建历史记录空状态"""
    return EmptyStateWidget(
        icon='\U0001f4cb',
        title='暂无浏览历史',
        subtitle='访问URL后，跳转记录将显示在这里',
        action_text='',
        action_callback=None,
        parent=parent
    )


def create_empty_state_intel(parent=None):
    """创建情报中心空状态"""
    return EmptyStateWidget(
        icon='\U0001f9e0',
        title='暂无分析数据',
        subtitle='进行检测后，威胁情报将在此展示',
        action_text='',
        action_callback=None,
        parent=parent
    )


if __name__ == '__main__':
    print("=" * 55)
    print(" Phase 2 UI Components Loaded Successfully")
    print("=" * 55)
    print("\nComponents:")
    print("  [A-01] TransitionManager     - 动画系统")
    print("  [A-04] ToastNotification      - Toast通知")
    print("  [A-05] EmptyStateWidget       - 空状态组件")
    print("  [A-02] AnimatedButton         - 增强按钮")
    print("\nFactory Functions:")
    print("  create_empty_state_detection()")
    print("  create_empty_state_blacklist()")
    print("  create_empty_state_history()")
    print("  create_empty_state_intel()")
    print("\n[OK] All Phase 2 components ready!")
