# PhishingDetector 项目结构说明

答辩时建议从 `main.py` 开始讲启动流程，再按下面模块展开。

## 根目录

- `main.py`：程序启动入口，负责初始化环境、数据库、主题和主窗口。
- `init_database.py`：SQLite 数据库初始化脚本。
- `run.bat` / `run_direct.bat`：Windows 启动脚本，会自动创建 `.venv` 并安装依赖。
- `requirements.txt`：Python 第三方依赖清单。
- `config.ini`：程序运行配置。
- `phishing.db`：运行时自动生成的 SQLite 数据库。
- `brand_templates.json`：品牌模板和视觉相似度识别资源。

## 核心模块

- `core/`：认证、数据库访问、安全工具、日志、快捷键、系统设置等基础能力。
- `ui/`：登录、主页、历史记录、统计分析、配置中心、沙箱、情报页面等界面文件。
- `detection/`：离线检测、在线检测、混合检测、行为分析、图关系分析、品牌模板和视觉相似度模型。
- `services/`：API 服务、浏览器插件联动、云同步、通知、反馈、报告生成和训练样本导入。
- `ai_training/`：机器学习模型结构、特征提取、训练和评估脚本。

## 资源与工具

- `assets/`：界面图标与静态资源。
- `browser_extension/`：浏览器扩展源码。
- `config/`：配置加密和密钥管理代码；真实密钥文件已清理，仅保留 `api_keys.example.json`。
- `tools/maintenance/`：环境检查、依赖安装、维护和阶段性优化脚本。
- `tools/data_tools/`：威胁情报导入、白名单生成、数据同步和品牌素材抓取脚本。
- `tools/training_tools/`：大型训练、视觉模型训练和工作台训练脚本。

## 已清理内容

以下内容属于运行产物或本地环境，不适合放入答辩项目包，已删除：

- `.venv/`
- `.idea/`
- `__pycache__/`
- `cache/`
- `logs/`
- `output/`
- `test_screenshots/`
- 项目压缩包和重复数据库
- 本地密钥、加密配置和真实 API Key 文件
