"""
检测报告生成模块
支持生成HTML格式的详细检测报告，包含- 检测结果摘- 风险分析详情
- 各引擎检测结- 建议措施
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
from datetime import datetime
from io import BytesIO
from typing import Any, Dict, List, Optional

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')

_MPL_READY = False
_MPL_PYPLOT = None


def _ensure_matplotlib():
    global _MPL_READY, _MPL_PYPLOT
    if _MPL_READY:
        return
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'Segoe UI', 'SimHei']
    plt.rcParams['axes.unicode_minus'] = False
    _MPL_PYPLOT = plt
    _MPL_READY = True


def _generate_risk_pie_chart(results: List[Dict], theme: str = 'light') -> str:
    """生成风险分布饼图，返回base64编码的图片"""
    _ensure_matplotlib()
    plt = _MPL_PYPLOT

    risk_counts = {'高': 0, '中': 0, '低': 0, '正常': 0}
    for r in results:
        risk = str(r.get('risk_level', '正常')).strip()
        if risk in risk_counts:
            risk_counts[risk] += 1
        else:
            risk_counts['正常'] += 1

    labels = []
    sizes = []
    colors = []
    color_map = {
        '高': '#ff4757',
        '中': '#ffa502',
        '低': '#2ed573',
        '正常': '#1e90ff',
    }

    for risk, count in risk_counts.items():
        if count > 0:
            labels.append(f'{risk} ({count})')
            sizes.append(count)
            colors.append(color_map[risk])

    if not sizes:
        return ''

    fig, ax = plt.subplots(figsize=(6, 4), facecolor='none')
    ax.set_facecolor('none')

    wedges, texts, autotexts = ax.pie(
        sizes,
        labels=labels,
        colors=colors,
        autopct='%1.1f%%',
        startangle=90,
        textprops={'fontsize': 10},
    )

    for autotext in autotexts:
        autotext.set_color('white')
        autotext.set_fontweight('bold')

    ax.set_title('风险等级分布', fontsize=14, fontweight='bold', pad=20)
    ax.axis('equal')

    buf = BytesIO()
    plt.savefig(buf, format='png', bbox_inches='tight', transparent=True, dpi=150)
    plt.close(fig)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')


def _generate_timeline_chart(results: List[Dict], theme: str = 'light') -> str:
    """生成检测时间线图，返回base64编码的图片"""
    _ensure_matplotlib()
    plt = _MPL_PYPLOT

    if not results:
        return ''

    timeline_data = {}
    for r in results:
        ts = r.get('timestamp', '')
        if not ts:
            continue
        date_str = ts[:10] if len(ts) >= 10 else ts
        if date_str not in timeline_data:
            timeline_data[date_str] = {'高': 0, '中': 0, '低': 0, '正常': 0}
        risk = str(r.get('risk_level', '正常')).strip()
        if risk in timeline_data[date_str]:
            timeline_data[date_str][risk] += 1

    if not timeline_data:
        return ''

    dates = sorted(timeline_data.keys())
    high_counts = [timeline_data[d]['高'] for d in dates]
    mid_counts = [timeline_data[d]['中'] for d in dates]
    low_counts = [timeline_data[d]['低'] for d in dates]
    normal_counts = [timeline_data[d]['正常'] for d in dates]

    fig, ax = plt.subplots(figsize=(10, 4), facecolor='none')
    ax.set_facecolor('none')

    x = range(len(dates))
    width = 0.2

    ax.bar([i - 1.5 * width for i in x], high_counts, width, label='高', color='#ff4757')
    ax.bar([i - 0.5 * width for i in x], mid_counts, width, label='中', color='#ffa502')
    ax.bar([i + 0.5 * width for i in x], low_counts, width, label='低', color='#2ed573')
    ax.bar([i + 1.5 * width for i in x], normal_counts, width, label='正常', color='#1e90ff')

    ax.set_xlabel('日期', fontsize=10)
    ax.set_ylabel('检测数', fontsize=10)
    ax.set_title('检测趋', fontsize=14, fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels(dates, rotation=45, ha='right', fontsize=8)
    ax.legend(loc='upper right')
    ax.grid(axis='y', alpha=0.3)

    plt.tight_layout()
    buf = BytesIO()
    plt.savefig(buf, format='png', bbox_inches='tight', transparent=True, dpi=150)
    plt.close(fig)
    buf.seek(0)
    return base64.b64encode(buf.read()).decode('utf-8')


def _get_risk_color(risk_level: str) -> str:
    """获取风险等级对应的颜色"""
    colors = {
        '': '#ff4757',
        '': '#ffa502',
        '': '#2ed573',
        '正常': '#1e90ff',
    }
    return colors.get(str(risk_level).strip(), '#747d8c')


def _get_risk_suggestion(risk_level: str) -> str:
    """根据风险等级提供建议"""
    suggestions = {
        'high': 'High risk. Do not visit this website or enter personal information.',
        'medium': 'Medium risk. Visit cautiously and verify the URL.',
        '低': '该网站存在低风险，但仍需保持警惕。建议核实网站来源后再进行操作。',
        '正常': '该网站风险较低，可以正常访问。但仍建议保持基本的安全意识',
    }
    return suggestions.get(str(risk_level).strip(), '请谨慎访问该网站')


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _coerce_detail_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, dict):
        nested = value.get('details')
        if nested is not None and nested is not value:
            items = _coerce_detail_list(nested)
            if items:
                return items
        text = json.dumps(value, ensure_ascii=False)
        return [text] if text else []
    if isinstance(value, (list, tuple, set)):
        items: List[str] = []
        for item in value:
            if isinstance(item, dict):
                preferred = (
                    item.get('reason')
                    or item.get('label')
                    or item.get('name')
                    or item.get('title')
                )
                if preferred is None:
                    preferred = json.dumps(item, ensure_ascii=False)
                text = str(preferred or '').strip()
            else:
                text = str(item or '').strip()
            if text:
                items.append(text)
        return items
    text = str(value).strip()
    return [text] if text else []


def _normalize_engine_payload(name: str, payload: Any, result: Dict) -> Dict[str, Any]:
    if isinstance(payload, dict):
        data = dict(payload)
    else:
        data = {'details': _coerce_detail_list(payload)}
    data['details'] = _coerce_detail_list(data.get('details'))
    data.setdefault('risk_level', result.get('risk_level', '-'))
    data['score'] = _safe_float(data.get('total_score', data.get('score', result.get('final_score', 0.0))))
    data.setdefault('name', name)
    return data


def _format_engine_details(result: Dict) -> str:
    """格式化各引擎检测结果"""
    details = result.get('details', {})
    if not details:
        return '<p>无详细检测数/p>'

    html_parts = []
    engine_names = {
        'offline': '离线检',
        'online': '在线情报',
        'ai': 'AI分析',
        'multimodal': '多模态检',
        'behavior': '行为分析',
        'adaptive': '自适应学习',
        'graph': '关联图谱',
    }

    if isinstance(details, dict):
        detail_items = details.items()
    else:
        fallback_details = _coerce_detail_list(details)
        if not fallback_details:
            return '<p>鏃犺缁嗘娴嬫暟鎹?/p>'
        detail_items = [('summary', {
            'risk_level': result.get('risk_level', '-'),
            'score': result.get('final_score', 0.0),
            'details': fallback_details,
        })]

    for engine, payload in detail_items:
        data = _normalize_engine_payload(engine, payload, result)
        if not data:
            continue
        name = engine_names.get(engine, engine)
        score = _safe_float(data.get('score', 0.0))
        risk = data.get('risk_level', '-')

        html_parts.append(f'''
        <div class="engine-card">
            <div class="engine-header">
                <span class="engine-name">{name}</span>
                <span class="engine-score" style="color: {_get_risk_color(risk)}">{risk} ({score:.2f})</span>
            </div>
            <div class="engine-details">
        ''')

        detail_list = _coerce_detail_list(data.get('details', []))
        if detail_list:
            for detail in detail_list[:5]:
                html_parts.append(f'<p>{detail}</p>')

        html_parts.append('</div></div>')

    return ''.join(html_parts)


def generate_html_report(
    results: List[Dict],
    title: str = '钓鱼网站检测报',
    include_charts: bool = True,
    theme: str = 'light',
) -> str:
    """
    生成HTML格式的检测报告
    参数:
        results: 检测结果列        title: 报告标题
        include_charts: 是否包含图表
        theme: 主题 ('light' 'dark')

    返回:
        str: HTML格式的报告内"    """
    bg_color = '#ffffff' if theme == 'light' else '#1a1a2e'
    text_color = '#2d3436' if theme == 'light' else '#dfe6e9'
    card_bg = '#f8f9fa' if theme == 'light' else '#16213e'
    border_color = '#dfe6e9' if theme == 'light' else '#2d3436'

    total_count = len(results)
    risk_counts = {'高': 0, '中': 0, '低': 0, '正常': 0}
    for r in results:
        risk = str(r.get('risk_level', '正常')).strip()
        if risk in risk_counts:
            risk_counts[risk] += 1

    high_risk_rate = (risk_counts['高'] / total_count * 100) if total_count > 0 else 0

    pie_chart = ''
    timeline_chart = ''
    if include_charts and results:
        pie_chart = _generate_risk_pie_chart(results, theme)
        timeline_chart = _generate_timeline_chart(results, theme)

    results_html = ''
    for idx, result in enumerate(results, 1):
        url = result.get('url', '-')
        risk = result.get('risk_level', '未知')
        score = result.get('final_score', 0)
        timestamp = result.get('timestamp', '-')
        suggestion = _get_risk_suggestion(risk)
        engine_details = _format_engine_details(result)

        results_html += f'''
        <div class="result-card" style="background: {card_bg}; border-left: 4px solid {_get_risk_color(risk)};">
            <div class="result-header">
                <span class="result-index">#{idx}</span>
                <span class="result-url">{url}</span>
                <span class="result-risk" style="background: {_get_risk_color(risk)};">{risk}</span>
            </div>
            <div class="result-meta">
                <span>得分: {score:.3f}</span>
                <span>时间: {timestamp}</span>
            </div>
            <div class="result-suggestion">
                <strong>建议:</strong> {suggestion}
            </div>
            <div class="result-engines">
                {engine_details}
            </div>
        </div>
        '''

    charts_html = ''
    if include_charts:
        charts_html = '<div class="charts-section">'
        if pie_chart:
            charts_html += f'''
            <div class="chart-card">
                <img src="data:image/png;base64,{pie_chart}" alt="风险分布">
            </div>
            '''
        if timeline_chart:
            charts_html += f'''
            <div class="chart-card">
                <img src="data:image/png;base64,{timeline_chart}" alt="检测趋势图">
            </div>
            '''
        charts_html += '</div>'

    html = f'''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: 'Microsoft YaHei', 'Segoe UI', sans-serif;
            background: {bg_color};
            color: {text_color};
            line-height: 1.6;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        .header {{
            text-align: center;
            padding: 40px 20px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border-radius: 16px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            font-size: 32px;
            margin-bottom: 10px;
        }}
        .header .subtitle {{
            opacity: 0.9;
            font-size: 14px;
        }}
        .summary {{
            display: grid;
            grid-template-columns: repeat(5, 1fr);
            gap: 16px;
            margin-bottom: 30px;
        }}
        .summary-card {{
            background: {card_bg};
            border-radius: 12px;
            padding: 20px;
            text-align: center;
            border: 1px solid {border_color};
        }}
        .summary-card .value {{
            font-size: 36px;
            font-weight: bold;
            margin-bottom: 5px;
        }}
        .summary-card .label {{
            font-size: 14px;
            opacity: 0.8;
        }}
        .charts-section {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .chart-card {{
            background: {card_bg};
            border-radius: 12px;
            padding: 20px;
            text-align: center;
            border: 1px solid {border_color};
        }}
        .chart-card img {{
            max-width: 100%;
            height: auto;
        }}
        .results-section {{
            margin-bottom: 30px;
        }}
        .section-title {{
            font-size: 24px;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid {border_color};
        }}
        .result-card {{
            background: {card_bg};
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 15px;
            border: 1px solid {border_color};
        }}
        .result-header {{
            display: flex;
            align-items: center;
            gap: 15px;
            margin-bottom: 10px;
        }}
        .result-index {{
            background: #667eea;
            color: white;
            width: 30px;
            height: 30px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: bold;
            font-size: 14px;
        }}
        .result-url {{
            flex: 1;
            font-family: monospace;
            word-break: break-all;
            font-size: 14px;
        }}
        .result-risk {{
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            font-size: 14px;
        }}
        .result-meta {{
            display: flex;
            gap: 20px;
            font-size: 13px;
            opacity: 0.8;
            margin-bottom: 10px;
        }}
        .result-suggestion {{
            background: rgba(102, 126, 234, 0.1);
            padding: 10px 15px;
            border-radius: 8px;
            font-size: 13px;
            margin-bottom: 15px;
        }}
        .result-engines {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 10px;
        }}
        .engine-card {{
            background: rgba(0, 0, 0, 0.05);
            border-radius: 8px;
            padding: 10px;
        }}
        .engine-header {{
            display: flex;
            justify-content: space-between;
            margin-bottom: 5px;
        }}
        .engine-name {{
            font-weight: bold;
            font-size: 13px;
        }}
        .engine-score {{
            font-size: 13px;
        }}
        .engine-details {{
            font-size: 12px;
            opacity: 0.8;
        }}
        .engine-details p {{
            margin: 3px 0;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            opacity: 0.7;
            font-size: 12px;
        }}
        @media print {{
            body {{
                background: white;
                color: black;
            }}
            .result-card, .summary-card, .chart-card {{
                break-inside: avoid;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{title}</h1>
            <div class="subtitle">生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>

        <div class="summary">
            <div class="summary-card">
                <div class="value">{total_count}</div>
                <div class="label">检测总数</div>
            </div>
            <div class="summary-card">
                <div class="value" style="color: #ff4757;">{risk_counts['高']}</div>
                <div class="label">高风险</div>
            </div>
            <div class="summary-card">
                <div class="value" style="color: #ffa502;">{risk_counts['中']}</div>
                <div class="label">中风险</div>
            </div>
            <div class="summary-card">
                <div class="value" style="color: #2ed573;">{risk_counts['低']}</div>
                <div class="label">低风险</div>
            </div>
            <div class="summary-card">
                <div class="value" style="color: #1e90ff;">{risk_counts['正常']}</div>
                <div class="label">正常</div>
            </div>
        </div>

        {charts_html}

        <div class="results-section">
            <h2 class="section-title">检测结果详情</h2>
            {results_html}
        </div>

        <div class="footer">
            <p>本报告由钓鱼网站检测系统自动生/p>
            <p>报告仅供参考，请结合实际情况做出判/p>
        </div>
    </div>
</body>
</html>
    '''

    return html


def generate_single_report(result: Dict, theme: str = 'light') -> str:
    """生成单个URL的检测报告"""
    return generate_html_report([result], title='钓鱼网站检测报', include_charts=False, theme=theme)


def get_detection_history(limit: int = 100, username: Optional[str] = None) -> List[Dict]:
    """从数据库获取检测历史"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    if username:
        cursor.execute('''
            SELECT url, risk_level, final_score, timestamp, details, used_engines
            FROM detection_history
            WHERE username = ?
            ORDER BY timestamp DESC
            LIMIT ?
        ''', (username, limit))
    else:
        cursor.execute('''
            SELECT url, risk_level, final_score, timestamp, details, used_engines
            FROM detection_history
            ORDER BY timestamp DESC
            LIMIT ?
        ''', (limit,))

    rows = cursor.fetchall()
    conn.close()

    results = []
    for row in rows:
        url, risk_level, final_score, timestamp, details_json, engines_json = row
        details = json.loads(details_json) if details_json else {}
        engines = json.loads(engines_json) if engines_json else []

        results.append({
            'url': url,
            'risk_level': risk_level,
            'final_score': final_score,
            'timestamp': timestamp,
            'details': details,
            'used_engines': engines,
        })

    return results


def save_report_to_file(content: str, filepath: str) -> bool:
    """保存报告到文件"""
    try:
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        return True
    except Exception:
        return False
