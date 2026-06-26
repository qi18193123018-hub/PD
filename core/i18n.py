"""
国际化支持模块。

支持中文/英文等多语言界面切换，支持实时切换。
"""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

_I18N_DIR = os.path.join(os.path.dirname(__file__), 'i18n')
_current_locale = 'zh_CN'
_translations: Dict[str, Dict[str, str]] = {}
_loaded_locales: set = set()
_change_callbacks: List[Callable[[str], None]] = []
_source_literal_map: Dict[str, Dict[str, str]] = {}

_LITERAL_OVERRIDES = {
    '用户：': {'en_US': 'User: '},
    '角色：': {'en_US': 'Role: '},
    '超级管理员': {'en_US': 'Super Administrator'},
    '管理员': {'en_US': 'Administrator'},
    '普通用户': {'en_US': 'User'},
    '设置': {'en_US': 'Settings'},
    '通知中心': {'en_US': 'Notification Center'},
    '正在加载...': {'en_US': 'Loading...'},
    '关闭': {'en_US': 'Close'},
    '最小化': {'en_US': 'Minimize'},
    '最大化/还原': {'en_US': 'Maximize / Restore'},
    '关于系统': {'en_US': 'About'},
    '首页': {'en_US': 'Home'},
    '白名单': {'en_US': 'Whitelist'},
    '关键字': {'en_US': 'Keyword'},
    '筛选条件': {'en_US': 'Filters'},
    '生成报告': {'en_US': 'Generate Report'},
    '暂停检测': {'en_US': 'Pause Detection'},
    '等待检测': {'en_US': 'Waiting for detection'},
    '等待结果': {'en_US': 'Waiting for result'},
    '等待截图': {'en_US': 'Waiting for screenshot'},
    '准备就绪': {'en_US': 'Ready'},
    '复制': {'en_US': 'Copy'},
    '导出': {'en_US': 'Export'},
    '批量删除': {'en_US': 'Batch Delete'},
    '清空历史': {'en_US': 'Clear History'},
    '清理过期数据': {'en_US': 'Clean Expired Data'},
    '导入URL': {'en_US': 'Import URLs'},
    '导出检测报告': {'en_US': 'Export Detection Report'},
    '批量': {'en_US': 'Batch'},
    '重检': {'en_US': 'Retry'},
    '搜索 URL 或关键字...': {'en_US': 'Search URL or keyword...'},
    '每行输入一个 URL': {'en_US': 'One URL per line'},
    '暂无可用截图': {'en_US': 'No screenshot available'},
    '点击按钮展开最近记录，点击 URL 或缩略图可切换查看。': {'en_US': 'Click to expand recent records. Click a URL or thumbnail to switch.'},
    'Detect完成后会在这里显示网址截图。': {'en_US': 'Completed detection screenshots will appear here.'},
    'Detect模式：': {'en_US': 'Detect Mode: '},
    '引擎状态：': {'en_US': 'Engine Status: '},
    '高风险': {'en_US': 'High Risk'},
    '中风险': {'en_US': 'Medium Risk'},
    '低风险': {'en_US': 'Low Risk'},
    '高': {'en_US': 'High'},
    '中': {'en_US': 'Medium'},
    '低': {'en_US': 'Low'},
    '正常': {'en_US': 'Normal'},
    '钓鱼': {'en_US': 'Phishing'},
    '可疑': {'en_US': 'Suspicious'},
    '全量': {'en_US': 'Full'},
    '全量模式': {'en_US': 'Full Mode'},
    '快速': {'en_US': 'Fast'},
    '在线': {'en_US': 'Online'},
    '离线': {'en_US': 'Offline'},
    '最近一年': {'en_US': 'Last Year'},
    '最近半年': {'en_US': 'Last 6 Months'},
    '最近三个月': {'en_US': 'Last 3 Months'},
    '自定义': {'en_US': 'Custom'},
    '条': {'en_US': 'items'},
    '三月': {'en_US': 'March'},
    '四月': {'en_US': 'April'},
    'Cancel任务': {'en_US': 'Cancel Task'},
    'Export结果': {'en_US': 'Export Results'},
    '相似度': {'en_US': 'Similarity'},
    '批量检测': {'en_US': 'Batch Detection'},
    '导出结果': {'en_US': 'Export Results'},
    '取消任务': {'en_US': 'Cancel Task'},
    '重置': {'en_US': 'Reset'},
    '全部': {'en_US': 'All'},
    '检测结果': {'en_US': 'Result'},
    '风险等级': {'en_US': 'Risk Level'},
    '检测时间': {'en_US': 'Detection Time'},
    '用户名': {'en_US': 'Username'},
    '操作': {'en_US': 'Actions'},
    '检测详情': {'en_US': 'Detection Details'},
    '项目': {'en_US': 'Item'},
    '详情': {'en_US': 'Details'},
    '检测概览': {'en_US': 'Detection Overview'},
    '评分信息': {'en_US': 'Score Details'},
    '离线检测': {'en_US': 'Offline Detection'},
    '检测网址': {'en_US': 'Detected URL'},
    '域名': {'en_US': 'Domain'},
    '关键词得分': {'en_US': 'Keyword Score'},
    '相似度得分': {'en_US': 'Similarity Score'},
    '正则得分': {'en_US': 'Regex Score'},
    '特征得分': {'en_US': 'Feature Score'},
    '综合得分': {'en_US': 'Total Score'},
    '时间戳': {'en_US': 'Timestamp'},
    '离线得分': {'en_US': 'Offline Score'},
    '在线得分': {'en_US': 'Online Score'},
    'AI 得分': {'en_US': 'AI Score'},
    '最终得分': {'en_US': 'Final Score'},
    '检测耗时(秒)': {'en_US': 'Elapsed (s)'},
    '检测模式': {'en_US': 'Detection Mode'},
    '使用引擎': {'en_US': 'Used Engines'},
    '在线情报': {'en_US': 'Online Intelligence'},
    '多模态补充': {'en_US': 'Multimodal Supplement'},
    '行为分析': {'en_US': 'Behavior Analysis'},
    '自适应分析': {'en_US': 'Adaptive Analysis'},
    '关系图谱': {'en_US': 'Relation Graph'},
    '检测结论': {'en_US': 'Detection Result'},
    '摘要': {'en_US': 'Summary'},
    '状态': {'en_US': 'Status'},
    '状态说明': {'en_US': 'Status Note'},
    '结果状态': {'en_US': 'Result State'},
    '提醒': {'en_US': 'Warnings'},
    '风险原因': {'en_US': 'Risk Reasons'},
    '关键词分类': {'en_US': 'Keyword Categories'},
    '补充信息': {'en_US': 'Additional Info'},
    '附加信息': {'en_US': 'Metadata'},
    '截图': {'en_US': 'Screenshot'},
    '无': {'en_US': 'None'},
    '是': {'en_US': 'Yes'},
    '否': {'en_US': 'No'},
    '检测设置': {'en_US': 'Detection Settings'},
    '多模态模板库': {'en_US': 'Multimodal Template Library'},
    '黑白名单': {'en_US': 'Lists'},
    '关键词库': {'en_US': 'Keyword Library'},
    '运行摘要': {'en_US': 'Runtime Summary'},
    '检测参数': {'en_US': 'Detection Parameters'},
    '引擎开关': {'en_US': 'Engine Toggles'},
    '基础设置': {'en_US': 'Basic Settings'},
    '浏览器扩展管理': {'en_US': 'Browser Extension Management'},
    '浏览器扩展Key管理': {'en_US': 'Browser Extension Key Management'},
    '资源管理': {'en_US': 'Resource Management'},
    '系统工具': {'en_US': 'System Tools'},
    '相似度阈值：': {'en_US': 'Similarity Threshold: '},
    '【检测引擎权重】（总和应为1.0）': {'en_US': '[Detection Engine Weights] (sum should be 1.0)'},
    '离线检测权重：': {'en_US': 'Offline Weight: '},
    '在线检测权重：': {'en_US': 'Online Weight: '},
    'AI 检测权重：': {'en_US': 'AI Weight: '},
    '多模态权重：': {'en_US': 'Multimodal Weight: '},
    '行为分析权重：': {'en_US': 'Behavior Weight: '},
    '自适应学习权重：': {'en_US': 'Adaptive Learning Weight: '},
    '关系图谱权重：': {'en_US': 'Relation Graph Weight: '},
    'AI 上下文长度：': {'en_US': 'AI Context Length: '},
    '【超时配置】（秒）': {'en_US': '[Timeouts] (seconds)'},
    '核心检测超时：': {'en_US': 'Core Detection Timeout: '},
    '扩展检测超时：': {'en_US': 'Extended Detection Timeout: '},
    'API请求超时：': {'en_US': 'API Request Timeout: '},
    '目标浏览器：': {'en_US': 'Target Browser: '},
    '默认有效期：': {'en_US': 'Default Validity: '},
    '本地 API 地址：': {'en_US': 'Local API Address: '},
    '自动测试链接：': {'en_US': 'Auto Test URL: '},
    '选中 Key 新有效期：': {'en_US': 'New Validity for Selected Key: '},
    '【性能与并发】': {'en_US': '[Performance & Concurrency]'},
    '并发线程数：': {'en_US': 'Concurrent Threads: '},
    '连接池大小：': {'en_US': 'Connection Pool Size: '},
    '浏览器超时：': {'en_US': 'Browser Timeout: '},
    'IP 信誉': {'en_US': 'IP Reputation'},
    'AI 检测': {'en_US': 'AI Detection'},
    '检测后自动保存历史记录': {'en_US': 'Auto-save history after detection'},
    '检测后自动清空输入框': {'en_US': 'Auto-clear input after detection'},
    '显示检测耗时': {'en_US': 'Show detection time'},
    '启用剪贴板监控': {'en_US': 'Enable clipboard monitor'},
    '显示桌面悬浮窗': {'en_US': 'Show floating desktop window'},
    '自动发放浏览器扩展 API Key': {'en_US': 'Auto issue browser extension API keys'},
    '加载到已安装浏览器': {'en_US': 'Load to Installed Browser'},
    '启动本地API': {'en_US': 'Start Local API'},
    '启动独立测试窗口': {'en_US': 'Launch Standalone Test Window'},
    '一键申请API Key': {'en_US': 'Apply for API Key'},
    '诊断扩展环境': {'en_US': 'Diagnose Extension Environment'},
    '打开扩展目录': {'en_US': 'Open Extension Folder'},
    '打开安装说明': {'en_US': 'Open Installation Guide'},
    '保存Key管理': {'en_US': 'Save Key Settings'},
    '刷新申请列表': {'en_US': 'Refresh Requests'},
    '同意发放': {'en_US': 'Approve'},
    '拒绝申请': {'en_US': 'Reject'},
    '撤销 Key': {'en_US': 'Revoke Key'},
    '更新选中Key有效期': {'en_US': 'Update Selected Key Validity'},
    '备份数据库': {'en_US': 'Backup Database'},
    '恢复数据库': {'en_US': 'Restore Database'},
    '小时': {'en_US': 'Hours'},
    '天': {'en_US': 'Days'},
    '年': {'en_US': 'Years'},
    '永久': {'en_US': 'Permanent'},
    '剩余时间': {'en_US': 'Time Left'},
    '申请时间': {'en_US': 'Requested At'},
    '审核人': {'en_US': 'Reviewer'},
    '时间范围': {'en_US': 'Time Range'},
    '全部用户': {'en_US': 'All Users'},
    '全部角色': {'en_US': 'All Roles'},
    '指标矩阵': {'en_US': 'Metric Matrix'},
    '风险脉冲': {'en_US': 'Risk Pulse'},
    '轨迹联动': {'en_US': 'Trace Link'},
    '总检测次数': {'en_US': 'Total Detections'},
    '当前筛选范围内记录数': {'en_US': 'Records in current scope'},
    '今日检测': {'en_US': "Today's Detections"},
    '今日完成的检测数': {'en_US': "Today's completed detections"},
    '风险链接数': {'en_US': 'Risky URLs'},
    '中高风险链接总数': {'en_US': 'Medium/high-risk URL count'},
    '安全链接数': {'en_US': 'Safe URLs'},
    '低风险与安全链接数': {'en_US': 'Low-risk and safe URL count'},
    '关键词总量': {'en_US': 'Keyword Count'},
    '离线关键词库存': {'en_US': 'Offline keyword inventory'},
    '高危特征数': {'en_US': 'High-risk Feature Count'},
    '高危特征数量': {'en_US': 'High-risk feature count'},
    '白名单域名': {'en_US': 'Whitelisted Domains'},
    '可信白名单域名': {'en_US': 'Trusted whitelisted domains'},
    '平均耗时(秒)': {'en_US': 'Average Time (s)'},
    '平均检测耗时': {'en_US': 'Average detection time'},
    '检测明细': {'en_US': 'Detection Details'},
    '跳至': {'en_US': 'Jump to'},
    '清除筛选': {'en_US': 'Clear Filters'},
    '导出图片': {'en_US': 'Export Image'},
    '导出CSV': {'en_US': 'Export CSV'},
    '上一页': {'en_US': 'Previous'},
    '下一页': {'en_US': 'Next'},
    '跳转': {'en_US': 'Jump'},
    '导出当前明细': {'en_US': 'Export Current Details'},
    '检测引擎': {'en_US': 'Detection Engine'},
    '系统/未归属': {'en_US': 'System / Unassigned'},
    '安全沙箱': {'en_US': 'Sandbox'},
    '网址导航': {'en_US': 'URL Navigation'},
    '当前URL': {'en_US': 'Current URL'},
    '跳转历史': {'en_US': 'Redirect History'},
    '安全日志': {'en_US': 'Security Log'},
    '输入网址...': {'en_US': 'Enter URL...'},
    '前往': {'en_US': 'Go'},
    '检测': {'en_US': 'Detect'},
    '浏览器': {'en_US': 'Browser'},
    '工具': {'en_US': 'Tools'},
    '清空日志': {'en_US': 'Clear Log'},
    '沙箱模式 - 安全浏览': {'en_US': 'Sandbox Mode - Safe Browsing'},
    '协议: -': {'en_US': 'Protocol: -'},
    '共享': {'en_US': 'Shared'},
    '安全预览': {'en_US': 'Safe Preview'},
    '主动学习队列': {'en_US': 'Active Learning Queue'},
    '等待标注': {'en_US': 'Pending Annotation'},
    '模型版本': {'en_US': 'Model Versions'},
    '训练工作台': {'en_US': 'Training Workbench'},
    '高风险集群': {'en_US': 'High-Risk Cluster'},
    '图谱探索': {'en_US': 'Graph Explorer'},
    '品牌模板': {'en_US': 'Brand Templates'},
    '视觉模板库': {'en_US': 'Visual Template Library'},
    '当前身份：': {'en_US': 'Current Role: '},
    '这里集中放置训练、主动学习、浏览器扩展 Key、用户管理、API 密钥和操作审计，便于后续维护与巡检。': {
        'en_US': 'Training, active learning, browser extension keys, user management, API keys, and audit logs are centralized here for maintenance and inspection.'
    },
    '例如：': {'en_US': 'Example: '},
    '正在准备': {'en_US': 'Preparing '},
    '正在读取': {'en_US': 'Loading '},
    '正在整理': {'en_US': 'Collecting '},
    '当前图表筛选：': {'en_US': 'Current Chart Filter: '},
    '当前卡片联动：': {'en_US': 'Current Card Link: '},
    '已切换为总览视图': {'en_US': 'Switched to overview'},
    '范围：': {'en_US': 'Scope: '},
    '条记录': {'en_US': ' records'},
    '得分': {'en_US': 'Score'},
    '耗时': {'en_US': 'Elapsed'},
    '用户': {'en_US': 'User'},
    '角色': {'en_US': 'Role'},
    '时间': {'en_US': 'Time'},
    '结果': {'en_US': 'Result'},
    '快速模式': {'en_US': 'Fast Mode'},
    '在线模式': {'en_US': 'Online Mode'},
    '离线模式': {'en_US': 'Offline Mode'},
    '自动选择（推荐）': {'en_US': 'Auto Select (Recommended)'},
    '有效期至': {'en_US': 'Valid Until'},
    '检测模式：': {'en_US': 'Detection Mode: '},
    '全量模式（核心结果先返回，扩展结果后台补充）': {
        'en_US': 'Full mode (core results return first, extended results continue in the background).'
    },
    '正在准备关键字库...': {'en_US': 'Preparing keyword library...'},
    '正在读取特征库和历史记录规模...': {'en_US': 'Loading feature library and history scale...'},
    '正在整理启动、切页与检测性能指标...': {'en_US': 'Collecting startup, page-switch, and detection performance metrics...'},
    '正在读取当前账号的浏览器扩展 API Key 状态...': {'en_US': 'Loading the browser extension API key status for the current account...'},
    '日常使用请点击“加载到已安装浏览器”。如果你要排查旧界面或缓存问题，再使用“启动独立测试窗口”。': {
        'en_US': 'For daily use, click "Load to Installed Browser". Use "Launch Standalone Test Window" only when troubleshooting old UI or cache issues.'
    },
    '这里用于统一管理浏览器扩展的 API Key 发放策略、审核状态和有效时间。管理员只能处理普通用户，超级管理员可以处理全部用户。': {
        'en_US': 'This area manages browser extension API key issuing rules, review status, and validity. Administrators can only handle regular users, while super administrators can handle all users.'
    },
    '支持数据库备份恢复。更多系统工具请使用左下角设置菜单中的【系统设置】。': {
        'en_US': 'Database backup and restore are supported. Use "Settings" in the lower-left menu for more system tools.'
    },
    '主题会立即预览；悬浮窗和剪贴板监控点击后会马上生效，点“保存设置”可在下次启动继续保持。': {
        'en_US': 'Theme changes preview immediately. Floating window and clipboard monitor take effect at once; click "Save Settings" to keep them on next launch.'
    },
    '点击图表可联动筛选下方明细，查看控制台中的风险分布轨迹': {
        'en_US': 'Click a chart to filter the detail table below and inspect the risk-distribution trace.'
    },
    '默认显示最新检测记录': {'en_US': 'Shows the latest detection records by default'},
    '沙箱功能使用受限模式运行': {'en_US': 'Sandbox is running in restricted mode'},
    '错误:': {'en_US': 'Error: '},
    '离屏模式下已主动禁用 WebEngine，沙箱将使用受限模式': {
        'en_US': 'WebEngine is intentionally disabled in offscreen mode, so the sandbox runs in restricted mode.'
    },
    '可用的安全浏览方式:': {'en_US': 'Available safe browsing options:'},
    '点击"🌐 浏览器"在系统浏览器中打开': {'en_US': 'Click "🌐 Browser" to open in the system browser'},
    '所有表单提交和脚本将被拦截': {'en_US': 'All form submissions and scripts will be blocked'},
    '安全日志 - 实时监控所有操作': {'en_US': 'Security Log - real-time monitoring of all actions'},
    '安全沙箱已初始化': {'en_US': 'Sandbox initialized'},
    '使用受限模式:': {'en_US': 'Using restricted mode: '},
    '⚠️ WebEngine不可用': {'en_US': '⚠️ WebEngine unavailable'},
    '输入网址后点击"前往"获取网页内容': {'en_US': 'Enter a URL and click "Go" to fetch page content'},
    '输入网址后点击"Go"获取网页内容': {'en_US': 'Enter a URL and click "Go" to fetch page content'},
    '点击"🌐 Browser"open in the system browser': {'en_US': 'Click "🌐 Browser" to open in the system browser'},
    '在系统浏览器中打开': {'en_US': 'open in the system browser'},
    '正在加载操作审计...': {'en_US': 'Loading audit log...'},
    '正在加载 API 密钥...': {'en_US': 'Loading API keys...'},
    '正在加载用户管理...': {'en_US': 'Loading user management...'},
    '正在加载 Key 管理...': {'en_US': 'Loading key management...'},
    '正在加载训练模块...': {'en_US': 'Loading training modules...'},
    '训练与主动学习': {'en_US': 'Training & Learning'},
    'Key管理': {'en_US': 'Key Management'},
    '用户管理': {'en_US': 'User Management'},
    'API密钥': {'en_US': 'API Keys'},
    '操作审计': {'en_US': 'Audit Log'},
}

_EN_DYNAMIC_PATTERNS = (
    (
        re.compile(r'^高风险\s*(\d+)\s+中风险\s*(\d+)\s+低风险\s*(\d+)\s+正常\s*(\d+)$'),
        lambda m: f'High Risk {m.group(1)}  Medium Risk {m.group(2)}  Low Risk {m.group(3)}  Normal {m.group(4)}',
    ),
    (
        re.compile(r'^(\d+)\s*条$'),
        lambda m: f'{m.group(1)} items',
    ),
    (
        re.compile(r'^检测模式：(.+)$'),
        lambda m: f"Detection Mode: {translate_literal_text(m.group(1), 'en_US')}",
    ),
    (
        re.compile(r'^引擎状态：(.+)$'),
        lambda m: f"Engine Status: {translate_literal_text(m.group(1), 'en_US')}",
    ),
    (
        re.compile(r'^检测明细（共 (\d+) 条，第 (\d+)\s*/\s*(\d+) 页，当前显示 (\d+)-(\d+) 条）$'),
        lambda m: f'Detection Details ({m.group(1)} total, page {m.group(2)}/{m.group(3)}, showing {m.group(4)}-{m.group(5)})',
    ),
    (
        re.compile(r'^检测明细（共 (\d+) 条）$'),
        lambda m: f'Detection Details ({m.group(1)} total)',
    ),
    (
        re.compile(r'^第 (\d+)\s*/\s*(\d+) 页$'),
        lambda m: f'Page {m.group(1)} / {m.group(2)}',
    ),
    (
        re.compile(r'^匹配 (\d+) 条，当前页 (\d+) 条$'),
        lambda m: f'Matched {m.group(1)} items, current page {m.group(2)} items',
    ),
    (
        re.compile(r'^按时间倒序分页加载，每页 (\d+) 条，可直接跳页或导出当前筛选$'),
        lambda m: f'Loaded by time in descending order, {m.group(1)} per page. You can jump pages or export the current filter.',
    ),
    (
        re.compile(r'^当前筛选共 (\d+) 条记录$'),
        lambda m: f'Current filter contains {m.group(1)} records',
    ),
    (
        re.compile(r'^当前图表筛选：(.+?) = (.+)$'),
        lambda m: f"Current Chart Filter: {translate_literal_text(m.group(1), 'en_US')} = {translate_literal_text(m.group(2), 'en_US')}",
    ),
    (
        re.compile(r'^当前卡片联动：(.+)$'),
        lambda m: f"Current Card Link: {translate_literal_text(m.group(1), 'en_US')}",
    ),
    (
        re.compile(r'^范围：(.+)$'),
        lambda m: 'Scope: ' + ' / '.join(translate_literal_text(part.strip(), 'en_US') for part in m.group(1).split('/')),
    ),
    (
        re.compile(r'^拦截资源：(\d+)$'),
        lambda m: f'Blocked Resources: {m.group(1)}',
    ),
    (
        re.compile(r'^模式：(.+?) \| 视图：(.+?) \| 域名：(.+?) \| 跳转 (\d+) \| 拦截 (\d+) \| 进度 ([\d.]+%)$'),
        lambda m: (
            f"Mode: {translate_literal_text(m.group(1), 'en_US')} | "
            f"View: {translate_literal_text(m.group(2), 'en_US')} | "
            f"Domain: {m.group(3)} | Redirects {m.group(4)} | "
            f"Blocked {m.group(5)} | Progress {m.group(6)}"
        ),
    ),
    (
        re.compile(r'^其他用户（(\d+)人）$'),
        lambda m: f'Other Users ({m.group(1)})',
    ),
    (
        re.compile(r'^原因 (\d+)$'),
        lambda m: f'Reason {m.group(1)}',
    ),
    (
        re.compile(r'^条目 (\d+)$'),
        lambda m: f'Item {m.group(1)}',
    ),
    (
        re.compile(r'^当前系统内共有 (\d+) 条关键词、(\d+) 条可信域名、(\d+) 条高风险特征、以及 (\d+) 条历史检测记录。$'),
        lambda m: (
            f'The system currently contains {m.group(1)} keywords, {m.group(2)} trusted domains, '
            f'{m.group(3)} high-risk features, and {m.group(4)} detection history records.'
        ),
    ),
    (
        re.compile(r'^最近一次启动进入主界面约 ([\\d.]+) 秒；最近一次检测首个结果约 ([\\d.]+) 秒；当前切换最慢的是“(.+)”，约 ([\\d.]+) 秒。$'),
        lambda m: (
            f'Last startup reached the main window in about {m.group(1)} s; '
            f'the last first-result latency was about {m.group(2)} s; '
            f'the slowest recent page switch was "{translate_literal_text(m.group(3), "en_US")}", about {m.group(4)} s.'
        ),
    ),
)


def _load_locale(locale: str) -> Dict[str, str]:
    """加载指定语言的翻译文件。"""
    if locale in _loaded_locales:
        return _translations.get(locale, {})

    filepath = os.path.join(_I18N_DIR, f'{locale}.json')
    if not os.path.exists(filepath):
        return {}

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
            _translations[locale] = data.get('translations', {})
            _loaded_locales.add(locale)
            return _translations[locale]
    except (json.JSONDecodeError, OSError):
        return {}


def register_locale_change_callback(callback: Callable[[str], None]) -> None:
    """注册语言切换回调函数。"""
    if callback not in _change_callbacks:
        _change_callbacks.append(callback)


def unregister_locale_change_callback(callback: Callable[[str], None]) -> None:
    """取消注册语言切换回调函数。"""
    if callback in _change_callbacks:
        _change_callbacks.remove(callback)


def set_locale(locale: str, notify: bool = True) -> bool:
    """设置当前语言。"""
    global _current_locale
    locale = 'zh_CN'
    if locale == _current_locale:
        return True
    _current_locale = locale
    if notify:
        for callback in _change_callbacks:
            try:
                callback(locale)
            except Exception:
                pass
    return True


def get_locale() -> str:
    """获取当前语言。"""
    return _current_locale


def get_available_locales() -> list:
    """获取可用语言列表。"""
    return ['zh_CN']


def get_locale_name(locale: str) -> str:
    """获取语言的显示名称。"""
    return '简体中文'


def tr(key: str, default: Optional[str] = None, **kwargs) -> str:
    """
    翻译文本。

    参数:
        key: 翻译键
        default: 默认文本（如果翻译不存在）
        **kwargs: 格式化参数

    返回:
        str: 翻译后的文本
    """
    translations = _translations.get(_current_locale, {})
    text = translations.get(key)

    if text is None:
        if default is not None:
            text = default
        else:
            text = key

    if kwargs:
        try:
            text = text.format(**kwargs)
        except (KeyError, ValueError):
            pass

    return text


def tr_list(keys: list, defaults: Optional[list] = None) -> list:
    """批量翻译文本列表。"""
    results = []
    for i, key in enumerate(keys):
        default = defaults[i] if defaults and i < len(defaults) else None
        results.append(tr(key, default))
    return results


def _iter_python_files() -> List[Path]:
    root = Path(__file__).resolve().parent
    paths: List[Path] = []
    for path in root.rglob('*.py'):
        if any(part.startswith('.venv') for part in path.parts):
            continue
        paths.append(path)
    return paths


def _unescape_literal(text: str) -> str:
    try:
        return ast.literal_eval(f'"{text}"')
    except Exception:
        return text


def _build_source_literal_map(locale: str) -> Dict[str, str]:
    cached = _source_literal_map.get(locale)
    if cached is not None:
        return cached

    translations = _load_locale(locale)
    mapping: Dict[str, str] = {}
    pattern = re.compile(
        r"tr\(\s*['\"](?P<key>[^'\"]+)['\"]\s*,\s*(?P<quote>['\"])(?P<default>(?:\\.|(?!\2).)*)\2",
        re.DOTALL,
    )

    for path in _iter_python_files():
        try:
            content = path.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        for match in pattern.finditer(content):
            key = match.group('key')
            default_text = _unescape_literal(match.group('default'))
            if not default_text:
                continue
            translated = translations.get(key)
            if translated:
                mapping.setdefault(default_text, translated)
                mapping.setdefault(default_text.strip(), translated)
                mapping.setdefault(default_text.replace('：', ': '), translated)

    for source, targets in _LITERAL_OVERRIDES.items():
        target = targets.get(locale)
        if target:
            mapping[source] = target

    _source_literal_map[locale] = mapping
    return mapping


def translate_literal_text(text: str, locale: Optional[str] = None) -> str:
    raw = str(text or '')
    target_locale = locale or _current_locale
    if not raw:
        return raw
    if target_locale == 'zh_CN':
        reverse_map: Dict[str, str] = {}
        en_map = _build_source_literal_map('en_US')
        for source, translated in en_map.items():
            reverse_map.setdefault(translated, source)
        for source, targets in _LITERAL_OVERRIDES.items():
            translated = targets.get('en_US')
            if translated:
                reverse_map.setdefault(translated, source)
        mapping = reverse_map
    else:
        mapping = _build_source_literal_map(target_locale)

    direct = mapping.get(raw)
    if direct:
        return direct

    stripped = raw.strip()
    direct = mapping.get(stripped)
    if direct:
        prefix = raw[: len(raw) - len(raw.lstrip())]
        suffix = raw[len(raw.rstrip()):]
        return f'{prefix}{direct}{suffix}'

    if target_locale == 'en_US':
        for pattern, formatter in _EN_DYNAMIC_PATTERNS:
            match = pattern.match(stripped)
            if not match:
                continue
            translated = formatter(match)
            prefix = raw[: len(raw) - len(raw.lstrip())]
            suffix = raw[len(raw.rstrip()):]
            return f'{prefix}{translated}{suffix}'

    candidate = raw
    for source, target in sorted(mapping.items(), key=lambda item: len(item[0]), reverse=True):
        if not source:
            continue
        if candidate.startswith(source):
            candidate = f'{target}{candidate[len(source):]}'
            break
    for source, target in sorted(mapping.items(), key=lambda item: len(item[0]), reverse=True):
        if not source:
            continue
        if f'\n{source}' in candidate:
            candidate = candidate.replace(f'\n{source}', f'\n{target}')

    if '\n' in candidate:
        translated_lines = [translate_literal_text(part, target_locale) for part in candidate.splitlines()]
        joined = '\n'.join(translated_lines)
        if joined != candidate:
            return joined

    replaced = candidate
    changed = False
    for source, target in sorted(mapping.items(), key=lambda item: len(item[0]), reverse=True):
        if not source or source == target or source not in replaced:
            continue
        replaced = replaced.replace(source, target)
        changed = True
    if changed:
        return replaced

    return raw


def translate_widget_tree(root: Any, locale: Optional[str] = None) -> None:
    target_locale = locale or _current_locale
    if root is None:
        return

    widgets = [root]
    try:
        widgets.extend(list(root.findChildren(object)))
    except Exception:
        pass

    for widget in widgets:
        try:
            if hasattr(widget, 'windowTitle') and hasattr(widget, 'setWindowTitle'):
                title = widget.windowTitle()
                translated = translate_literal_text(title, target_locale)
                if translated != title:
                    widget.setWindowTitle(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'text') and hasattr(widget, 'setText'):
                current = widget.text()
                if isinstance(current, str):
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setText(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'placeholderText') and hasattr(widget, 'setPlaceholderText'):
                current = widget.placeholderText()
                if isinstance(current, str):
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setPlaceholderText(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'toolTip') and hasattr(widget, 'setToolTip'):
                current = widget.toolTip()
                if isinstance(current, str):
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setToolTip(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'title') and hasattr(widget, 'setTitle'):
                current = widget.title()
                if isinstance(current, str):
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setTitle(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'count') and hasattr(widget, 'itemText') and hasattr(widget, 'setItemText'):
                for index in range(widget.count()):
                    current = widget.itemText(index)
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setItemText(index, translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'count') and hasattr(widget, 'tabText') and hasattr(widget, 'setTabText'):
                for index in range(widget.count()):
                    current = widget.tabText(index)
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setTabText(index, translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'count') and hasattr(widget, 'item') and widget.__class__.__name__ == 'QListWidget':
                for index in range(widget.count()):
                    item = widget.item(index)
                    if item is None:
                        continue
                    current = item.text()
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        item.setText(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'rowCount') and hasattr(widget, 'columnCount') and hasattr(widget, 'item'):
                for row in range(widget.rowCount()):
                    for column in range(widget.columnCount()):
                        item = widget.item(row, column)
                        if item is None:
                            continue
                        current = item.text()
                        translated = translate_literal_text(current, target_locale)
                        if translated != current:
                            item.setText(translated)
        except Exception:
            pass

        try:
            if widget.__class__.__name__ == 'QTreeWidget' and hasattr(widget, 'topLevelItemCount'):
                def _translate_tree_item(item: Any) -> None:
                    columns = 0
                    try:
                        columns = item.columnCount()
                    except Exception:
                        columns = 2
                    for column in range(max(1, columns)):
                        current = item.text(column)
                        translated = translate_literal_text(current, target_locale)
                        if translated != current:
                            item.setText(column, translated)
                    for child_index in range(item.childCount()):
                        child = item.child(child_index)
                        if child is not None:
                            _translate_tree_item(child)

                for index in range(widget.topLevelItemCount()):
                    top_item = widget.topLevelItem(index)
                    if top_item is not None:
                        _translate_tree_item(top_item)
        except Exception:
            pass

        try:
            if hasattr(widget, 'toHtml') and hasattr(widget, 'setHtml'):
                current = widget.toHtml()
                if isinstance(current, str):
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setHtml(translated)
            elif hasattr(widget, 'toPlainText') and hasattr(widget, 'setPlainText'):
                current = widget.toPlainText()
                if isinstance(current, str):
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        widget.setPlainText(translated)
        except Exception:
            pass

        try:
            if hasattr(widget, 'columnCount') and hasattr(widget, 'horizontalHeaderItem'):
                for index in range(widget.columnCount()):
                    item = widget.horizontalHeaderItem(index)
                    if item is None:
                        continue
                    current = item.text()
                    translated = translate_literal_text(current, target_locale)
                    if translated != current:
                        item.setText(translated)
        except Exception:
            pass


class I18n:
    """国际化支持类，用于在类中方便地访问翻译。"""

    def __init__(self, prefix: str = ''):
        self._prefix = prefix

    def tr(self, key: str, default: Optional[str] = None, **kwargs) -> str:
        """翻译文本，自动添加前缀。"""
        full_key = f'{self._prefix}.{key}' if self._prefix else key
        return tr(full_key, default, **kwargs)

    def __call__(self, key: str, default: Optional[str] = None, **kwargs) -> str:
        """快捷调用方式。"""
        return self.tr(key, default, **kwargs)


def create_english_translations():
    """创建英文翻译文件。"""
    translations = {
        "app.name": "Phishing Detector",
        "app.title": "Phishing Website Detection System",

        "menu.home": "Home",
        "menu.history": "History",
        "menu.stats": "Statistics",
        "menu.config": "Settings",
        "menu.about": "About",

        "tab.single": "Single Detection",
        "tab.batch": "Batch Detection",

        "button.detect": "Detect",
        "button.cancel": "Cancel",
        "button.clear": "Clear",
        "button.export": "Export",
        "button.import": "Import",
        "button.generate_report": "Generate Report",
        "button.save": "Save",
        "button.delete": "Delete",
        "button.add": "Add",
        "button.edit": "Edit",
        "button.close": "Close",
        "button.confirm": "Confirm",
        "button.apply": "Apply",
        "button.reset": "Reset",

        "label.url": "URL",
        "label.risk_level": "Risk Level",
        "label.score": "Score",
        "label.elapsed": "Time",
        "label.status": "Status",
        "label.details": "Details",
        "label.timestamp": "Time",
        "label.username": "Username",
        "label.password": "Password",
        "label.language": "Language",
        "label.theme": "Theme",

        "risk.high": "High",
        "risk.medium": "Medium",
        "risk.low": "Low",
        "risk.normal": "Normal",
        "risk.unknown": "Unknown",

        "status.ready": "Ready",
        "status.detecting": "Detecting...",
        "status.completed": "Completed",
        "status.failed": "Failed",
        "status.cancelled": "Cancelled",
        "status.processing": "Processing...",

        "message.no_results": "No results yet",
        "message.detection_complete": "Detection complete",
        "message.export_complete": "Export complete",
        "message.import_complete": "Import complete",
        "message.report_generated": "Report generated",
        "message.saved": "Saved successfully",
        "message.deleted": "Deleted successfully",
        "message.confirm_delete": "Are you sure you want to delete?",
        "message.confirm_clear": "Are you sure you want to clear?",
        "message.error_occurred": "An error occurred",

        "placeholder.url": "Enter URL to detect",
        "placeholder.batch_urls": "Enter one URL per line",

        "header.url": "URL",
        "header.risk": "Risk Level",
        "header.score": "Score",
        "header.time": "Time",
        "header.summary": "Summary",

        "settings.detection": "Detection Settings",
        "settings.display": "Display Settings",
        "settings.account": "Account Settings",
        "settings.api": "API Settings",
        "settings.whitelist": "Whitelist",
        "settings.blacklist": "Blacklist",
        "settings.keywords": "Keywords",

        "chart.risk_distribution": "Risk Distribution",
        "chart.detection_trend": "Detection Trend",
        "chart.engine_hits": "Engine Hits",

        "report.title": "Phishing Detection Report",
        "report.generated_at": "Generated at",
        "report.total_count": "Total Detections",
        "report.high_risk": "High Risk",
        "report.medium_risk": "Medium Risk",
        "report.low_risk": "Low Risk",
        "report.normal": "Normal",
        "report.suggestion": "Suggestion",
        "report.details": "Details",
    }

    os.makedirs(_I18N_DIR, exist_ok=True)
    filepath = os.path.join(_I18N_DIR, 'en_US.json')

    data = {
        "locale": "en_US",
        "name": "English",
        "version": "1.0.0",
        "translations": translations
    }

    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    return filepath


def init_i18n():
    """初始化国际化模块。"""
    os.makedirs(_I18N_DIR, exist_ok=True)
    global _current_locale
    _current_locale = 'zh_CN'
    _load_locale(_current_locale)
