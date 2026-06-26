#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
================================================================================
  PhishingDetector 统一设计系统 (Design System) — v2.0
================================================================================

【文件作用】
本文件是整个项目的"视觉规范中心"——类似于装修公司的"配色方案+材料清单"。
所有界面元素的颜色、字体大小、间距、圆角、按钮样式等都在这里统一定义。
其他页面文件通过 import 本文件来获取样式，确保整个程序界面风格一致。

【设计风格】Cyberpunk-Tech 深色科技风
  - 主色调: 科技蓝 (#3f9fff)
  - 强调色: 霓虹青 (#00ffc8)
  - 背景: 深邃蓝黑 (rgba(3,12,25))
  - 整体感觉: 像科幻电影中的控制台界面

【使用方式示例】
    from theme import Theme
    color = Theme.color.primary           → 获取主色调 '#3f9fff'
    size = Theme.font.h1                  → 获取一级标题字号 24
    radius = Theme.radius.large            → 获取大圆角 18px
    style = Theme.input_style()            → 获取输入框完整CSS样式字符串
    style = Theme.button_primary_style()   → 获取主按钮完整CSS样式字符串

【文件结构】
  ┌─────────────────────────────────────────────────────────────┐
  │ ThemeColors      → 颜色定义（主色/背景/文字/边框/状态）     │
  │ ThemeFont        → 字体层级（H1/H2/H3/正文/说明/小字）      │
  │ ThemeSpacing     → 间距规范（基于8px栅格系统）              │
  │ ThemeRadius      → 圆角规范（小/中/大/特大）               │
  │ Theme            → 主题入口类（聚合以上所有，提供快捷方法）   │
  │ get_checkbox_style() → 复选框原生Qt样式                     │
  │ apply_glass_shadow()  → 毛玻璃阴影效果                      │
  └─────────────────────────────────────────────────────────────┘
"""

from typing import Dict, Optional


class ThemeColors:
    """
    【颜色系统】定义了整个应用程序用到的所有颜色。

    使用"语义化命名"——即颜色名表达用途而非外观。
    例如：用 "danger"（危险）而不是 "red"（红色），
    这样如果将来要换配色方案，只需修改这里的值即可。

    【子分类说明】
    - Primary:   主色调（按钮、链接、高亮等主要交互元素）
    - Accent:     强调色（次要高亮、成功状态、特殊标记）
    - Background: 背景色（窗口、面板、卡片、输入框的底色）
    - Text:       文字颜色（标题、正文、次要文字、暗淡文字）
    - Border:     边框颜色（默认边框、悬停边框、聚焦边框）
    - Status:     状态颜色（危险/警告/成功/信息/安全）
    """

    class Primary:
        """主色调 — 科技蓝系。用于主要按钮、链接、活跃元素。"""
        primary = '#3f9fff'              # 核心主色（纯蓝色）
        primary_rgb = 'rgb(63, 159, 255)' # RGB格式（用于需要RGB的场景）
        primary_rgba = 'rgba(63, 159, 255, {alpha})'  # RGBA格式（支持透明度）
        primary_hover = 'rgba(94, 228, 255, 0.87)'   # 鼠标悬停时的亮蓝色
        primary_soft = 'rgba(63, 159, 255, 0.46)'     # 柔和版主色（半透明）
        primary_light = 'rgba(94, 228, 255, 0.66)'    # 浅亮版主色
        glow = 'rgba(40, 201, 255, 0.72)'             # 发光效果色（用于光晕）

    class Accent:
        """强调色 — 霓虹青绿色系。用于成功状态、特殊标签、装饰线条。"""
        cyan = '#00ffc8'
        cyan_rgb = 'rgb(0, 255, 200)'
        cyan_rgba = 'rgba(0, 255, 200, {alpha})'
        cyan_soft = 'rgba(0, 255, 200, 0.51)'          # 柔和青色
        cyan_light = 'rgba(0, 212, 255, {alpha})'      # 浅青色
        green = '#34debe'                                # 绿色变体
        green_rgba = 'rgba(52, 235, 190, {alpha})'

    class Background:
        """背景色 — 从深到浅的层级体系。"""
        window = 'rgba(3, 12, 25, 1.0)'      # 最深层：窗口/屏幕背景（近乎黑色）
        panel = 'rgba(6, 19, 36, 0.92)'       # 面板层：功能区域的背景
        panel_solid = 'rgba(6, 19, 36, 235)'  # 面板不透明版
        card = 'rgba(8, 28, 53, 0.92)'        # 卡片层：单个内容块的背景
        card_solid = 'rgba(8, 28, 53, 224)'   # 卡片不透明版
        input = 'rgba(9, 22, 40, 0.92)'       # 输入框背景
        input_focus = 'rgba(9, 22, 40, 0.96)' # 输入框聚焦时背景
        surface = 'rgba(9, 27, 48, 0.96)'     # 表面层：列表项、表格行等
        surface_dark = 'rgba(5, 18, 35, 0.92)'# 深表面：侧边栏、工具栏
        overlay = 'rgba(5, 18, 35, 173)'      # 遮罩层：弹窗背后的半透明遮罩
        transparent = 'transparent'            # 完全透明

    class Text:
        """文字颜色 — 从最重要到最不重要的层级。"""
        main = '#eef8ff'         # 主要文字：标题、重要内容
        secondary = '#7ca5c9'    # 次要文字：说明文字、描述
        tertiary = '#7ea7ca'     # 三级文字：辅助信息
        dim = '#86b6da'          # 暗淡文字：不太重要的提示
        hint = '#80a8cb'         # 提示文字：占位符文本
        muted = '#a8c8e8'        # 弱化文字：禁用状态的文字
        accent_text = '#8de6ff'  # 强调文字：高亮关键词
        bright = '#dff0ff'       # 明亮文字：白色区域上的文字
        bright_alt = '#dff6ff'   # 明亮替代
        white = '#ffffff'        # 纯白
        f0f8ff = '#f0f8ff'       # 近白
        f7fbff = '#f7fbff'       # 极浅蓝白

    class Border:
        """边框颜色 — 用于分隔不同区域的线条颜色。"""
        default = 'rgba(63, 159, 255, 0.46)'     # 默认边框（半透明蓝）
        hover = 'rgba(94, 228, 255, 0.87)'        # 鼠标悬停边框
        focus = '#28c9ff'                          # 聚焦边框（输入框获焦时）
        focus_cyan = 'rgba(0, 255, 200, 0.51)'    # 聚焦青色
        subtle = 'rgba(63, 159, 255, 0.36)'       # 微弱边框
        soft = 'rgba(63, 159, 255, 0.26)'         # 柔和边框（几乎看不见）
        cyan_default = 'rgba(0, 255, 200, 0.51)'  # 青色默认边框
        cyan_subtle = 'rgba(0, 255, 200, 0.26)'   # 青色微弱边框

    class Status:
        """状态颜色 — 表示操作结果的语义化颜色。"""
        danger = '#ff6b5b'                        # 危险/错误（红色）
        danger_bg = 'rgba(255, 107, 91, 0.92)'   # 危险背景
        warning = '#ffbe56'                       # 警告（橙黄色）
        warning_bg = 'rgba(255, 190, 86, 0.92)'  # 警告背景
        success = '#4caf50'                       # 成功（绿色）
        success_bg = 'rgba(76, 175, 80, 0.92)'   # 成功背景
        info = '#4ac6ff'                          # 信息（蓝色）
        info_bg = 'rgba(74, 198, 255, 0.92)'     # 信息背景
        safe = 'rgba(52, 235, 190, 0.92)'        # 安全（青绿）


class ThemeFont:
    """
    【字体层级系统】定义了界面中所有文字的大小和粗细。

    使用"三级标题+正文"的层级体系，类似Word文档的"标题1/标题2/正文"结构。
    层级越大的文字越显眼，用于吸引注意力；
    层级越小的文字越不显眼，用于辅助信息。

    【使用场景】
    - h1(24px): 页面主标题，如"钓鱼链接检测"
    - h2(18px): 模块标题，如"检测结果"、"历史记录"
    - h3(16px): 子模块标题，如"检测详情"
    - body(14px): 正文内容（最常用的字号）
    - caption(12px): 说明文字、标注
    - small(11px): 次要信息、时间戳
    - tiny(10px): 极小文字、版权信息
    """

    h1 = 24           # 一级标题（页面大标题）
    h1_bold = 'bold'  # 一级标题粗细
    h2 = 18           # 二级标题（模块标题）
    h2_bold = '800'   # 二级标题粗细（超粗）
    h3 = 16           # 三级标题（子模块标题）
    h3_bold = '800'   # 三级标题粗细
    body = 14         # 正文（默认字号）
    body_bold = '700' # 正文加粗
    caption = 12      # 说明文字
    caption_bold = '700'
    small = 11        # 小字
    tiny = 10         # 极小字

    line_height_tight = 1.3     # 紧凑行高（用于空间受限处）
    line_height_normal = 1.4    # 正常行高（默认）
    line_height_relaxed = 1.5   # 舒适行高（用于长文本）
    line_height_loose = 1.55     # 宽松行高（用于段落文本）


class ThemeSpacing:
    """
    【间距系统】基于8px栅格的间距规范。

    "8px栅格"是UI设计的行业标准——所有间距都是8的倍数（4,8,12,16,20,24,32）。
    这让界面看起来整齐有序，元素之间的距离有规律可循。

    【命名规则】
    - xs(4px)  : 极小间距（图标与文字之间）
    - sm(8px)  : 小间距（按钮内边距）
    - md(12px) : 中等间距（标签之间）
    - lg(16px) : 大间距（卡片内边距）
    - xl(20px) : 特大间距（区块之间）
    - xxl(24px): 超大间距（主要分区）
    - xxxl(32px): 巨大间距（页面边缘）
    """

    xs = 4
    sm = 8
    md = 12
    lg = 16
    xl = 20
    xxl = 24
    xxxl = 32

    padding_input_v = 8     # 输入框垂直内边距
    padding_input_h = 16    # 输入框水平内边距
    padding_card = 16       # 卡片内边距
    padding_panel = 20      # 面板内边距
    padding_compact = 10    # 紧凑模式内边距

    margin_item_v = 8       # 条目间垂直间距
    margin_section = 20     # 区块间间距
    margin_page = 24        # 页面边距


class ThemeRadius:
    """
    【圆角系统】定义了界面元素的圆角大小。

    圆角让界面看起来更柔和友好。不同的元素使用不同大小的圆角：
    - 小圆角(8px): 按钮、标签、列表项
    - 中圆角(12px): 下拉框、输入框
    - 大圆角(18px): 面板、卡片、分组框
    """

    small = 8          # 小圆角：标签、紧凑按钮
    medium = 12        # 中圆角：下拉框、输入框
    large = 18         # 大圆角：面板、卡片
    xlarge = 20        # 特大圆角：弹窗
    input = 14         # 输入框专用圆角
    button = 14        # 按钮专用圆角
    card = 14          # 卡片专用圆角
    panel = 18         # 面板专用圆角
    tab = 14           # 标签页专用圆角
    tag = 10           # 标签专用圆角
    list_item = 10     # 列表项专用圆角
    table = 16         # 表格专用圆角


class Theme:
    """
    【主题入口类】统一访问所有设计令牌（Design Tokens）的中心枢纽。

    这是整个设计系统的"总入口"。其他文件只需要：
      from theme import Theme
      Theme.color.primary   → 拿到颜色
      Theme.font.h1         → 拿到字号
      Theme.spacing.md      → 拿到间距
      Theme.input_style()   → 拿到完整CSS样式字符串

    【提供的快捷方法】
    - get_color(name, alpha)  → 获取带透明度的颜色字符串
    - input_style()           → 输入框完整样式（支持聚焦/错误状态）
    - button_primary_style()  → 主按钮样式（蓝色渐变）
    - button_secondary_style()→ 次要按钮样式（透明蓝底）
    - card_style()            → 卡片容器样式
    - tab_widget_style()      → 标签页组件样式
    - list_widget_style()     → 列表组件样式
    - table_widget_style()    → 表格组件样式
    - group_box_style()       → 分组容器样式
    - label_style(level)      → 标签样式（按层级）
    - checkbox_style()        → 复选框样式
    - combo_box_style()       → 下拉框样式
    - scrollbar_style()       → 滚动条样式
    """

    color = ThemeColors()   # 颜色实例
    font = ThemeFont()      # 字体实例
    spacing = ThemeSpacing() # 间距实例
    radius = ThemeRadius()  # 圆角实例

    @staticmethod
    def get_color(name: str, alpha: float = 1.0) -> str:
        """
        【功能】通过语义化名称获取带透明度的RGBA颜色字符串。

        【参数】name: 颜色名称（如'primary', 'danger', 'panel'等）
        【参数】alpha: 透明度 0.0=完全透明 ~ 1.0=完全不透明
        【返回】RGBA格式颜色字符串，如 'rgba(63, 159, 255, 0.5)'

        【示例】
        Theme.get_color('primary', 0.5) → 'rgba(63, 159, 255, 0.5)'
        Theme.get_color('danger')         → 'rgba(255, 107, 91, 1.0)'
        """
        colors_map = {
            'primary': f'rgba(63, 159, 255, {alpha})',
            'primary_hover': f'rgba(94, 228, 255, {alpha})',
            'cyan': f'rgba(0, 255, 200, {alpha})',
            'panel': f'rgba(6, 19, 36, {alpha})' if alpha < 1 else 'rgba(6, 19, 36, 0.92)',
            'card': f'rgba(8, 28, 53, {alpha})' if alpha < 1 else 'rgba(8, 28, 53, 0.92)',
            'input': f'rgba(9, 22, 40, {alpha})' if alpha < 1 else 'rgba(9, 22, 40, 0.92)',
            'surface': f'rgba(9, 27, 48, {alpha})' if alpha < 1 else 'rgba(9, 27, 48, 0.96)',
            'surface_dark': f'rgba(5, 18, 35, {min(alpha, 0.92)})',
            'text_main': f'rgba(238, 248, 255, {alpha})',
            'text_secondary': f'rgba(124, 165, 201, {alpha})',
            'text_dim': f'rgba(134, 182, 218, {alpha})',
            'border': f'rgba(63, 159, 255, {min(alpha * 0.46 / max(alpha, 0.01), 0.46)})' if alpha < 1 else 'rgba(63, 159, 255, 0.46)',
            'danger': f'rgba(255, 107, 91, {alpha})',
            'warning': f'rgba(255, 190, 86, {alpha})',
            'success': f'rgba(76, 175, 80, {alpha})',
            'info': f'rgba(74, 198, 255, {alpha})',
        }
        return colors_map.get(name, f'rgba(128, 128, 128, {alpha})')

    @staticmethod
    def input_style(focused: bool = False, error: bool = False) -> str:
        """
        【功能】生成输入框(QLineEdit)的完整QSS样式字符串。

        【参数】focused: 是否处于聚焦状态（用户正在输入）
        【参数】error:   是否处于错误状态（如URL格式不合法）
        【返回】完整的CSS样式字符串，可直接 setStyleSheet() 使用

        【样式包含】背景色、边框（默认/聚焦/错误/悬停）、圆角、内边距、字体
        """
        border_color = Theme.color.Border.focus if focused else (
            '#ff6b5b' if error else Theme.color.Border.default)
        bg = Theme.color.Background.input_focus if focused else Theme.color.Background.input
        return (
            f"QLineEdit{{background:{bg};border:1px solid {border_color};"
            f"border-radius:{Theme.radius.input}px;padding:{Theme.spacing.padding_input_v}px {Theme.spacing.padding_input_h}px;"
            f"color:{Theme.color.Text.bright};font-size:{Theme.font.body}px;}}"
            f"QLineEdit:hover{{border-color:{Theme.color.Border.hover};}}"
            f"QLineEdit:focus{{border-color:{Theme.color.Border.focus};background:{Theme.color.Background.input_focus};}}"
        )

    @staticmethod
    def button_primary_style(hover_text: str = None) -> str:
        """
        【功能】生成主按钮（蓝色渐变）的完整QSS样式字符串。

        主按钮用于最重要的操作，如"开始检测"、"确认"、"提交"等。
        样式特点：蓝色渐变背景 + 白色文字 + 圆角边框 + 悬停/按下/禁用状态

        【参数】hover_text: 可选的悬停时额外样式（一般不需要传）
        """
        base = (
            f"QPushButton{{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            f"stop:0 rgba(30,100,200,240),stop:1 rgba(20,70,160,240));"
            f"color:#fff;border-radius:{Theme.radius.button}px;font-size:{Theme.font.body}px;font-weight:800;"
            f"padding:{Theme.spacing.sm}px {Theme.spacing.lg}px;border:1px solid rgba(100,180,255,60);}}"
            f"QPushButton:hover{{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            f"stop:0 rgba(40,120,220,250),stop:1 rgba(30,90,180,250));border-color:rgba(120,200,255,90);}}"
            f"QPushButton:pressed{{background:qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            f"stop:0 rgba(20,80,160,240),stop:1 rgba(15,60,130,240);}}"
            f"QPushButton:disabled{{background:rgba(40,60,80,150);color:rgba(150,170,190,150);}}"
        )
        if hover_text:
            base += f"QPushButton:hover{{'{hover_text}'}}"
        return base

    @staticmethod
    def button_secondary_style() -> str:
        """【功能】生成次要按钮（透明蓝底+蓝字）的QSS样式。用于"取消"、"返回"等非主要操作。"""
        return (
            f"QPushButton{{background:rgba(63,159,255,25);color:#8abce6;"
            f"border-radius:{Theme.radius.tag}px;font-size:{Theme.font.caption}px;font-weight:700;"
            f"padding:{Theme.spacing.xs}px {Theme.spacing.md}px;border:1px solid rgba(63,159,255,46);}}"
            f"QPushButton:hover{{background:rgba(63,159,255,45);}}"
            f"QPushButton:pressed{{background:rgba(63,159,255,60);}}"
        )

    @staticmethod
    def card_style(border_color: str = None) -> str:
        """【功能】生成卡片容器(QFrame)的QSS样式。用于包裹一组相关内容的矩形区域（带边框和圆角）。"""
        bc = border_color or Theme.color.Border.default
        return (
            f"QFrame{{background:{Theme.color.Background.panel};"
            f"border:1px solid {bc};border-radius:{Theme.radius.panel}px;}}"
        )

    @staticmethod
    def tab_widget_style() -> str:
        """【功能】生成标签页(QTabWidget)的完整QSS样式。用于多页面切换界面顶部的标签栏。"""
        return (
            f"QTabWidget::pane{{background-color:{Theme.color.Background.panel_solid};"
            f"border:1px solid {Theme.color.Border.default};border-radius:{Theme.radius.panel}px;}}"
            f"QTabBar::tab{{background-color:{Theme.color.Background.card_solid};color:{Theme.color.Text.bright};"
            f"border:1px solid {Theme.color.Border.subtle};"
            f"border-top-left-radius:{Theme.radius.tab}px;border-top-right-radius:{Theme.radius.tab}px;"
            f"padding:10px 18px;margin-right:6px;}}"
            f"QTabBar::tab:selected{{background-color:rgba(12,48,90,245);"
            f"border:1px solid {Theme.color.Primary.primary_hover};color:{Theme.color.Text.white};font-weight:800;}}"
            f"QTabBar::tab:hover{{background-color:rgba(10,38,70,240);}}"
        )

    @staticmethod
    def list_widget_style() -> str:
        """【功能】生成列表组件(QListWidget)的QSS样式。用于显示条目列表（如历史记录、特征列表）。"""
        return (
            f"QListWidget{{background-color:{Theme.color.Background.surface_dark};"
            f"border:1px solid {Theme.color.Border.default};border-radius:{Theme.radius.large}px;padding:{Theme.spacing.sm}px;}}"
            f"QListWidget::item{{color:{Theme.color.Text.bright};padding:12px 14px;"
            f"border-radius:{Theme.radius.list_item}px;border:1px solid {Theme.color.Border.subtle};"
            f"font-size:{Theme.font.body - 1}px;font-weight:700;}}"
            f"QListWidget::item:selected{{background-color:rgba(21,104,255,71);"
            f"border:1px solid rgba(100,215,255,87);}}"
            f"QListWidget::item:hover{{background-color:rgba(17,67,126,76);}}"
        )

    @staticmethod
    def table_widget_style(header_bg: str = None) -> str:
        """【功能】生成表格组件(QTableWidget)的QSS样式。用于显示结构化数据（如检测报告表格）。"""
        hb = header_bg or 'rgba(11,31,56,0.98)'
        return (
            f"QTableWidget{{background:{Theme.color.Background.surface};color:{Theme.color.Text.main};"
            f"border:1px solid {Theme.color.Border.soft};border-radius:{Theme.radius.table}px;"
            f"gridline-color:rgba(255,255,255,0.06);font-size:{Theme.font.body - 1}px;}}"
            f"QHeaderView::section{{background:{hb};color:{Theme.color.Primary.glow};"
            f"border:none;padding:8px;font-weight:800;}}"
            f"QTableWidget::item:selected{{background-color:rgba(21,104,255,71);}}"
            f"QTableWidget::item:hover{{background-color:rgba(17,67,126,76);}}"
        )

    @staticmethod
    def group_box_style(title_color: str = None) -> str:
        """【功能】生成分组容器(QGroupBox)的QSS样式。用于将相关的设置选项分组显示（带标题栏）。"""
        tc = title_color or Theme.color.Primary.primary
        return (
            f"QGroupBox{{color:{tc};font-weight:bold;border:none;"
            f"border-radius:{Theme.radius.large}px;margin-top:10px;padding-top:12px;"
            f"background-color:{Theme.color.Background.panel};}}"
            "QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 6px;}"
        )

    @staticmethod
    def label_style(level: str = 'body') -> str:
        """
        【功能】根据层级名称生成文字标签(QLabel)的CSS样式。
        【参数】level: 'h1'大标题/'h2'模块标题/'h3'子标题/'body'正文/'caption'说明/'small'小字/'hint'提示
        """
        sizes = {
            'h1': (Theme.font.h1, '800', Theme.color.Text.main),
            'h2': (Theme.font.h2, '800', Theme.color.Text.f0f8ff),
            'h3': (Theme.font.h3, '800', Theme.color.Text.main),
            'body': (Theme.font.body, 'normal', Theme.color.Text.main),
            'caption': (Theme.font.caption, 'normal', Theme.color.Text.secondary),
            'small': (Theme.font.small, 'normal', Theme.color.Text.secondary),
            'hint': (Theme.font.caption, 'normal', Theme.color.Text.hint),
        }
        size, weight, color = sizes.get(level, sizes['body'])
        return f"color:{color};font-size:{size}px;font-weight:{weight};"

    @staticmethod
    def checkbox_style() -> str:
        """【功能】生成复选框(QCheckBox)的基础文字样式（不含勾选框/indicator部分）。"""
        return (
            f"QCheckBox{{color:{Theme.color.Text.muted};spacing:8px;"
            f"font-size:{Theme.font.body - 1}px;background-color:transparent;}}"
        )

    @staticmethod
    def combo_box_style() -> str:
        """【功能】生成下拉框(QComboBox)的完整QSS样式，含下拉箭头和弹出选项列表的样式。"""
        return (
            f"QComboBox{{background:{Theme.color.Background.input};"
            f"border:1px solid {Theme.color.Border.default};border-radius:{Theme.radius.medium}px;"
            f"padding:{Theme.spacing.sm}px {Theme.spacing.md}px {Theme.spacing.sm}px {Theme.spacing.sm}px;"
            f"font-size:{Theme.font.body - 1}px;font-weight:700;color:{Theme.color.Text.bright};}}"
            f"QComboBox:hover{{border-color:{Theme.color.Border.hover};}}"
            f"QComboBox::drop-down{{border:none;width:24px;}}"
            f"QComboBox::down-arrow{{image:none;border-left:6px solid transparent;"
            f"border-right:6px solid transparent;border-top:6px solid {Theme.color.Text.secondary};"
            f"margin-right:8px;}}"
            f"QComboBox QAbstractItemView{{background:{Theme.color.Background.panel};"
            f"color:{Theme.color.Text.bright};border:1px solid {Theme.color.Border.default};"
            f"border-radius:{Theme.radius.medium}px;selection-background-color:{Theme.color.Primary.primary_rgba.format(alpha='0.3')};}}"
        )

    @staticmethod
    def scrollbar_style() -> str:
        """【功能】生成滚动条(QScrollBar)的QSS样式——细长半透明蓝色风格（8px宽圆角滑块）。"""
        return (
            "QScrollBar:vertical{background:rgba(5,18,35,115);width:8px;border-radius:4px;}"
            "QScrollBar::handle:vertical{background:rgba(63,159,255,35);border-radius:4px;min-height:30px;}"
            "QScrollBar::handle:vertical:hover{background:rgba(63,159,255,60);}"
            "QScrollBar::add-line:vertical{height:0;}"
            "QScrollBar::sub-line:vertical{height:0;}"
            "QScrollBar:horizontal{background:rgba(5,18,35,115);height:8px;border-radius:4px;}"
            "QScrollBar::handle:horizontal{background:rgba(63,159,255,35);border-radius:4px;min-width:30px;}"
            "QScrollBar::handle:horizontal:hover{background:rgba(63,159,255,60);}"
        )


def get_theme_tokens() -> Dict[str, str]:
    """
    【功能】获取所有设计令牌的字典（旧代码兼容接口）。

    返回一个包含所有颜色/样式key-value对的字典，供不使用Theme类的旧代码使用。
    新代码建议直接用 Theme.color.xxx 来获取颜色。
    """
    return {
        'primary': Theme.color.Primary.primary,
        'accent': Theme.color.Primary.primary,
        'accent_hex': Theme.color.Primary.primary,
        'accent_soft': Theme.color.Primary.glow,
        'panel': Theme.color.Background.panel,
        'panel_bg': Theme.color.Background.panel,
        'surface': Theme.color.Background.surface,
        'card_bg': Theme.color.Background.surface,
        'input_bg': Theme.color.Background.input,
        'input_bg_focus': Theme.color.Background.input_focus,
        'window_bg': Theme.color.Background.window,
        'text_main': Theme.color.Text.main,
        'text_secondary': Theme.color.Text.secondary,
        'secondary_text': Theme.color.Text.secondary,
        'text_dim': Theme.color.Text.dim,
        'text_muted': Theme.color.Text.muted,
        'border': Theme.color.Border.default,
        'border_mid': Theme.color.Border.default,
        'border_soft': Theme.color.Border.subtle,
        'border_hover': Theme.color.Border.hover,
        'danger': Theme.color.Status.danger,
        'warning': Theme.color.Status.warning,
        'success': Theme.color.Status.success,
        'info': Theme.color.Status.info,
    }


def normalize_stylesheet(css: str) -> str:
    """【功能】清理CSS样式字符串——将多余空白压缩成单个空格，去除首尾空格。用于优化样式表体积。"""
    import re
    css = re.sub(r'\s+', ' ', css).strip()
    return css


def _color_from_token(token: str, default=None):
    """
    【功能】通过token名称获取QColor颜色对象（旧代码兼容接口）。

    与 Theme.get_color() 不同的是，这个函数返回Qt的QColor对象（而非字符串），
    用于需要直接操作Qt颜色对象的场景。
    """
    tokens_map = {
        'primary': Theme.color.Primary.primary,
        'accent': Theme.color.Primary.primary,
        'accent_soft': Theme.color.Primary.glow,
        'panel': Theme.color.Background.panel,
        'surface': Theme.color.Background.surface,
        'input_bg': Theme.color.Background.input,
        'window_bg': Theme.color.Background.window,
        'text_main': Theme.color.Text.main,
        'text_secondary': Theme.color.Text.secondary,
        'secondary_text': Theme.color.Text.secondary,
        'text_dim': Theme.color.Text.dim,
        'border': Theme.color.Border.default,
        'border_soft': Theme.color.Border.subtle,
        'danger': Theme.color.Status.danger,
        'warning': Theme.color.Status.warning,
        'success': Theme.color.Status.success,
        'info': Theme.color.Status.info,
    }
    from qt_compat import QColor
    color_str = tokens_map.get(token, default or tokens_map.get('primary', '#3f9fff'))
    if isinstance(color_str, str):
        return QColor(color_str)
    return color_str


def apply_glass_shadow(widget, blur_radius=20, shadow_color=None, alpha=None, y_offset=4):
    """
    【功能】给任意Qt控件添加"毛玻璃阴影"效果（投影/阴影）。

    【参数】widget:       目标控件（如QFrame、QLabel等）
    【参数】blur_radius:  模糊半径，值越大阴影越扩散（默认20）
    【参数】shadow_color: 阴影颜色（字符串格式如'rgba(0,0,0,80)'）
    【参数】alpha:        阴影透明度0-255（与shadow_color二选一）
    【参数】y_offset:     阴影垂直偏移量（正数=向下偏移）

    【效果】控件下方出现柔和的半透明阴影，让界面更有层次感（类似卡片浮起的效果）。
    """
    try:
        from qt_compat import QGraphicsDropShadowEffect, QColor
        effect = QGraphicsDropShadowEffect(widget)
        effect.setBlurRadius(blur_radius)
        if alpha is not None and shadow_color is None:
            shadow_color = f'rgba(0,0,0,{alpha})'
        if isinstance(shadow_color, str):
            color = QColor(shadow_color)
        else:
            color = QColor(0, 0, 0, 80)
        effect.setColor(color)
        effect.setOffset(0, y_offset)
        widget.setGraphicsEffect(effect)
        return True
    except Exception:
        return False


def polish_combo_popup_view(combo, view=None, background=None, border=None, text=None,
                              hover_background=None, selected_background=None,
                              radius=None, min_width=None, **kwargs):
    """优化下拉框弹出视图（兼容旧接口 - 接受所有原始参数）"""
    try:
        target = view or (combo.view() if combo else None)
        if target:
            bg = background or Theme.color.Background.panel
            text_color = text or Theme.color.Text.bright
            border_color = border or Theme.color.Border.default
            sel_bg = selected_background or Theme.color.Primary.primary_rgba.format(alpha="0.3")
            target.setStyleSheet(
                f'background:{bg};'
                f'color:{text_color};'
                f'border:1px solid {border_color};'
                f'selection-background-color:{sel_bg};'
                'outline:none;'
                'padding:4px 8px;'
            )
    except Exception:
        pass


def localize_dialog_buttons(dialog):
    """本地化对话框按钮（兼容空实现）"""
    pass


def theme_palette(mode='dark', accent=None):
    """获取主题调色板（兼容旧接口）"""
    return get_theme_tokens()


def current_theme_state():
    """获取当前主题状态（兼容旧接口）"""
    return {'mode': 'dark', 'accent': 'cyan', 'version': '2.0'}


def apply_theme(widget_or_app, mode='dark'):
    """应用主题到组件（兼容旧接口）"""
    try:
        bg = Theme.color.Background.window
        if hasattr(widget_or_app, 'setStyleSheet'):
            if widget_or_app.__class__.__name__ == 'QApplication':
                return True
            widget_or_app.setStyleSheet(f'QWidget{{background:{bg};}}')
        elif hasattr(widget_or_app, 'setPalette'):
            from qt_compat import QPalette
            pal = widget_or_app.palette()
            pal.setColor(QPalette.Window, __import__('QColor').fromString(bg))
            widget_or_app.setPalette(pal)
        return True
    except Exception:
        return False


def set_theme_state(mode='dark', accent_name=None):
    """设置主题状态（兼容旧接口）"""
    return True


def available_theme_presets():
    """获取可用主题预设列表（兼容旧接口）"""
    return [
        {'id': 'cyberpunk_dark', 'name': 'Cyberpunk Dark', 'mode': 'dark'},
        {'id': 'midnight_blue', 'name': 'Midnight Blue', 'mode': 'dark'},
    ]


def get_checkbox_style(text_color='#eef8ff'):
    """
    【功能】生成复选框(QCheckBox)的完整原生Qt样式——包含勾选框(indicator)的绘制。

    与 Theme.checkbox_style() 不同，这个函数额外定义了勾选框的外观：
    - 18x18px圆角方形
    - 未选中：蓝色边框 + 深色背景
    - 选中时：蓝色填充 + 蓝色边框
    - 禁用时：半透明

    【参数】text_color: 复选框文字颜色（默认浅蓝白色）
    【返回】完整的QSS样式字符串
    """
    return (
        f"QCheckBox{{color:{text_color};spacing:10px;font-size:13px;background-color:transparent;}}"
        "QCheckBox::indicator{width:18px;height:18px;border-radius:4px;border:2px solid rgba(63,159,255,120);background:rgba(15,25,45,0.95);}"
        "QCheckBox::indicator:hover{border-color:rgba(63,159,255,200);}"
        "QCheckBox::indicator:checked{background:#3f9fff;border-color:#3f9fff;}"
        "QCheckBox::indicator:disabled{opacity:0.45;}"
    )


def install_chinese_context_menu(widget):
    """安装中文上下文菜单（兼容空实现）"""
    pass


if __name__ == '__main__':
    print("=" * 60)
    print("PhishingDetector 设计系统 v2.0")
    print("=" * 60)
    print(f"\n字体层级:")
    print(f"  H1:   {Theme.font.h1}px (标题)")
    print(f"  H2:   {Theme.font.h2}px (模块)")
    print(f"  H3:   {Theme.font.h3}px (子模块)")
    print(f"  Body: {Theme.font.body}px (正文)")
    print(f"  Cap:  {Theme.font.caption}px (辅助)")
    print(f"\n间距系统 (8px栅格):")
    print(f"  XS={Theme.spacing.xs}, SM={Theme.spacing.md}, MD={Theme.spacing.md}")
    print(f"  LG={Theme.spacing.lg}, XL={Theme.spacing.xxl}, XXL={Theme.spacing.xxl}")
    print(f"\n圆角系统:")
    print(f"  Small={Theme.radius.small}, Medium={Theme.radius.medium}, Large={Theme.radius.large}")
    print(f"\n主要颜色:")
    print(f"  Primary: {Theme.color.Primary.primary}")
    print(f"  Cyan:    {Theme.color.Accent.cyan}")
    print(f"  Danger:  {Theme.color.Status.danger}")
    print(f"  Success: {Theme.color.Status.success}")
    print("\n✅ 设计系统加载成功!")
