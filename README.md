# PhishingDetector Delivery README

这是交付版入口说明。更详细的中文说明见 `项目使用说明.md`。

## Quick Start

1. 解压压缩包。
2. 双击 `run.bat` 启动。
3. 首次运行会自动创建 `.venv` 并安装依赖，需要联网。
4. 默认超级管理员账号：

| Username | Password | Role |
|---|---|---|
| admin | admin123 | super_admin |

如需查看启动日志，请运行 `run_direct.bat`。

## Requirements

- Windows 10/11
- Python 3.11.x
- 首次安装依赖需要网络

## Verification

交付前验证结果：

- Python compileall: PASS
- Dependency/resource check: PASS
- Database check: PASS
- Full feature flow test: 182 PASS, 0 FAIL

最新报告：`output/all_pages_all_features_flow_20260625_210133.md`。

## Main Features

- URL 规范化与钓鱼风险检测
- 离线规则、黑名单、白名单、关键词、正则检测
- AI/机器学习模型检测
- 在线情报检测，可配置 API Key
- 视觉相似度与品牌模板检测
- 关系图谱与 GNN 分析
- 安全沙箱预览
- 历史记录、统计分析、审计、用户权限管理
- Chrome/Edge 浏览器扩展联动
