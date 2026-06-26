#!/usr/bin/env python3
# -*- coding: utf-8 -*-


import atexit
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import logging


APP_DIR = os.path.dirname(os.path.abspath(__file__))
MODULE_PATHS = [
    'core',
    'ui',
    'detection',
    'services',
    'ai_training',
    os.path.join('tools', 'maintenance'),
    os.path.join('tools', 'data_tools'),
    os.path.join('tools', 'training_tools'),
]

for module_path in MODULE_PATHS:
    full_path = os.path.join(APP_DIR, module_path)
    if os.path.isdir(full_path) and full_path not in sys.path:
        sys.path.insert(0, full_path)

from log_config import setup_logging, get_logger
from performance_monitor import record_metric


def _setup_venv_path():
    """
    【功能】把项目内置虚拟环境(.venv)的库路径添加到Python的搜索路径中。

    【为什么需要这个？】
    项目使用"虚拟环境"来管理安装的第三方库（如Qt、torch等）。
    虚拟环境就是一个文件夹(.venv)，里面包含了项目需要的所有Python包。
    这个函数的作用就是告诉Python："嘿，去 .venv 文件夹里找库吧！"

    【工作原理】
    1. 找到本文件(main.py)所在的目录
    2. 在该目录下寻找 .venv 文件夹
    3. 根据操作系统类型(Windows/Mac/Linux)找到正确的库路径
    4. 把这个路径插入到 sys.path（Python的库搜索列表）的最前面
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    venv_dir = os.path.join(script_dir, '.venv')
    if not os.path.exists(venv_dir):
        return

    if sys.platform == 'win32':
        site_packages = os.path.join(venv_dir, 'Lib', 'site-packages')
    else:
        py_ver = f'python{sys.version_info.major}.{sys.version_info.minor}'
        site_packages = os.path.join(venv_dir, 'lib', py_ver, 'site-packages')

    if os.path.exists(site_packages) and site_packages not in sys.path:
        sys.path.insert(0, site_packages)
    if os.path.exists(os.path.join(venv_dir, 'pyvenv.cfg')):
        os.environ['VIRTUAL_ENV'] = venv_dir


def _clean_path_for_dll():
    """
    【功能】清理Windows系统的PATH环境变量，防止DLL（动态链接库）加载出错。

    【为什么需要这个？】
    Windows系统通过PATH环境变量来查找DLL文件。如果PATH中包含中文路径或
    特殊字符，某些库（特别是Qt和Python的DLL）可能无法正确加载，导致程序崩溃。
    这个函数就像一个"清洁工"，把PATH中可能导致问题的路径清理掉，
    只保留程序运行必需的路径（Python目录、Qt目录、Windows系统目录）。

    【处理逻辑】
    1. 获取当前系统的PATH环境变量
    2. 过滤掉包含非ASCII字符（如中文）的路径
    3. 确保Python、PySide6/PyQt5、Windows系统目录在PATH最前面
    4. 将清理后的PATH写回系统环境变量
    """
    path_env = os.environ.get('PATH', '')
    python_dir = os.path.dirname(sys.executable)
    site_packages = os.path.join(python_dir, 'Lib', 'site-packages')
    pyside6_dir = os.path.join(site_packages, 'PySide6')
    pyqt5_dir = os.path.join(site_packages, 'PyQt5')

    required_paths = [
        python_dir,
        os.path.join(python_dir, 'DLLs'),
        pyside6_dir,
        pyqt5_dir,
        os.environ.get('SystemRoot', r'C:\Windows'),
        os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'),
    ]

    clean_paths = []
    for path in path_env.split(os.pathsep):
        if not path:
            continue
        try:
            path.encode('ascii')
            clean_paths.append(path)
        except UnicodeEncodeError:
            continue

    for required_path in required_paths:
        if required_path and os.path.exists(required_path) and required_path not in clean_paths:
            clean_paths.insert(0, required_path)

    os.environ['PATH'] = os.pathsep.join(clean_paths)


def _maybe_preload_torch():
    """
    【功能】在Qt界面启动之前，尝试预先加载PyTorch（深度学习框架）。

    【为什么需要这个？】
    PyTorch包含一个叫"c10.dll"的核心库。如果先启动Qt图形界面，再加载PyTorch，
    有时会出现DLL初始化冲突的错误。通过在Qt启动前就先把torch import进来，
    可以避免这个时序问题。

    【注意】这是一个"尽力而为"的操作：
    - 如果环境变量 PHISHING_SKIP_TORCH_PRELOAD=1，则跳过（用于调试）
    - 如果torch没安装（ImportError），也不会报错，只是跳过
    """
    logger = get_logger(__name__)
    if os.environ.get('PHISHING_SKIP_TORCH_PRELOAD', '0') == '1':
        return
    try:
        import torch  # noqa: F401
        logger.info('已预加载 torch')
    except ImportError as exc:
        logger.warning(f'torch 预加载失败: {exc}')


_setup_venv_path()
setup_logging()
_clean_path_for_dll()
_maybe_preload_torch()
os.environ.setdefault('QT_API', 'pyside6')

from qt_compat import (
    QApplication,
    QMessageBox,
    QFont,
    Qt,
    QT_BINDING,
    install_input_wheel_guard,
    qInstallMessageHandler,
)

from splash_screen import SplashScreen
from theme import apply_theme, install_chinese_context_menu

DB_PATH = os.path.join(APP_DIR, 'phishing.db')


def _configure_qt_runtime():
    """
    【功能】配置Qt图形框架和内嵌浏览器(QtWebEngine)的运行参数。

    【QtWebEngine是什么？】
    QtWebEngine是Qt内置的浏览器内核（基于Chromium，和Google Chrome同源）。
    本项目的"安全沙箱"功能就是用它来打开可疑链接的。但这个组件会产生大量
    日志信息，需要在这里进行"静音"处理。

    【具体做了什么】
    1. 设置Chromium启动参数：关闭磁盘缓存、关闭GPU着色器缓存等（减少磁盘IO）
    2. 设置日志级别为3（只显示严重错误）
    3. 创建一个临时目录给WebEngine用，程序退出时自动删除（atexit注册清理函数）
    """
    def _merge_chromium_flags(*flags):
        existing = os.environ.get('QTWEBENGINE_CHROMIUM_FLAGS', '')
        merged = [item for item in existing.split() if item]
        for flag in flags:
            if flag not in merged:
                merged.append(flag)
        os.environ['QTWEBENGINE_CHROMIUM_FLAGS'] = ' '.join(merged)

    if sys.platform == 'win32':
        _merge_chromium_flags(
            '--disable-disk-cache',
            '--disable-gpu-shader-disk-cache',
            '--disable-quota-checks',
            '--disable-logging',
            '--log-level=3',
        )
        os.environ['QT_LOGGING_RULES'] = '*.debug=false;qt.webenginecontext.debug=false'

    temp_dir = tempfile.mkdtemp(prefix='phishing_detector_')
    os.environ['QTWEBENGINE_TEMP_DIR'] = temp_dir
    atexit.register(lambda: shutil.rmtree(temp_dir, ignore_errors=True))


def _install_qt_message_filter():
    """
    【功能】安装一个"日志过滤器"，屏蔽Qt/Chromium产生的噪音日志。

    【为什么需要这个？】
    QtWebEngine（内嵌浏览器）运行时会产生大量日志信息，比如：
    "disk_cache"、"cookie"、"quota"、"storage"等。这些对开发者调试有用，
    但对普通用户来说就是"噪音"。这个过滤器会在日志输出前检查，
    如果包含这些关键词就直接丢弃，不显示在控制台上。
    """
    silent_keywords = {
        'qtwebengine', 'chromium', 'disk_cache', 'shader_disk_cache', 'service_worker', 'indexed_db',
        'cache_storage', 'cookie', 'samesite', 'cross-site', 'quota', 'storage', 'database', 'cache',
        'temporary file', 'wm_activateapp', 'qwindowscontext::windowsproc',
        'release of profile requested but webenginepage still not deleted',
    }

    def message_handler(msg_type, context, message):
        lowered = (message or '').lower()
        if any(keyword in lowered for keyword in silent_keywords):
            return
        print(message)

    qInstallMessageHandler(message_handler)


def _init_database_if_needed():
    """
    【功能】初始化（或连接已有的）SQLite数据库，并应用性能优化参数。

    【数据库是什么？为什么需要它？】
    数据库就像一个"电子表格文件"，用来持久化存储所有数据：
    - 检测历史记录（你检测过的每个URL及其结果）
    - 特征库（35万+条钓鱼特征：关键词、正则表达式、域名等）
    - 用户配置（界面设置、检测参数等）
    - 用户账号信息

    本项目使用SQLite，它是一个"文件型数据库"——所有数据都存在一个叫
    phishing.db的文件中，不需要安装额外的数据库服务器软件。

    【性能优化参数说明】
    - journal_mode=WAL: 使用"预写日志"模式，读写更快（允许同时读和写）
    - synchronous=NORMAL: 不每次写入都同步磁盘，速度更快（少量崩溃风险）
    - cache_size=-10000: 使用10MB内存作为缓存（减少磁盘读取）
    - temp_store=MEMORY: 临时表放在内存中（加速排序/分组操作）
    - mmap_size=256MB: 内存映射文件，直接用内存访问数据库文件
    - busy_timeout=5000: 如果数据库被锁定，最多等5秒（防止忙等待）

    【返回值】(关键词数量, 黑名单数量, 白名单数量) — 用于启动画面显示
    """
    if not os.path.exists(DB_PATH):
        import init_database
        init_database.init_db()

    with sqlite3.connect(DB_PATH, timeout=10, isolation_level=None) as conn:
        cursor = conn.cursor()
        cursor.execute('PRAGMA journal_mode=WAL')
        cursor.execute('PRAGMA synchronous=NORMAL')
        cursor.execute('PRAGMA cache_size=-10000')
        cursor.execute('PRAGMA temp_store=MEMORY')
        cursor.execute('PRAGMA mmap_size=268435456')
        cursor.execute('PRAGMA busy_timeout=5000')

        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='feature_library'")
        has_feature_library = cursor.fetchone() is not None

        if not has_feature_library:
            keyword_count = 0
            blacklist_count = 0
            whitelist_count = 0
        else:
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword'")
            keyword_count = cursor.fetchone()[0]
            cursor.execute(
                "SELECT COUNT(*) FROM feature_library "
                "WHERE (feature_type='keyword' AND risk_weight > 0.7) OR feature_type='regex'"
            )
            blacklist_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='domain' AND risk_weight < 0")
            whitelist_count = cursor.fetchone()[0]

    return keyword_count, blacklist_count, whitelist_count


def _init_i18n():
    """
    【功能】初始化国际化(i18n)多语言支持系统。

    【i18n是什么？】
    "i18n"是"internationalization"（国际化）的缩写（首尾字母中间有18个字母）。
    它让程序可以支持多种语言界面。本项目主要使用中文(zh_CN)，
    但架构上支持扩展到英文、日文等其他语言。

    【做了什么】
    1. 调用 i18n.init_i18n() 加载翻译文件
    2. 设置默认语言为简体中文 zh_CN
    3. 检查config.ini配置文件，确保language设置正确
    """
    from i18n import init_i18n, set_locale
    init_i18n()
    set_locale('zh_CN', notify=False)
    config_path = os.path.join(APP_DIR, 'config.ini')
    if os.path.exists(config_path):
        import configparser
        config = configparser.ConfigParser()
        config.read(config_path, encoding='utf-8')
        if 'Settings' not in config:
            config['Settings'] = {}
        if config['Settings'].get('language') != 'zh_CN':
            config['Settings']['language'] = 'zh_CN'
            try:
                with open(config_path, 'w', encoding='utf-8') as config_file:
                    config.write(config_file)
            except OSError:
                pass


def _show_boot_splash():
    """
    【功能】创建并显示程序启动画面（Splash Screen/闪屏）。

    【启动画面是什么？】
    就是你打开程序时最先看到的那个带进度条和Logo的窗口。
    它的作用是：
    1. 让用户知道"程序正在启动，没有卡死"
    2. 显示初始化进度（数据库加载、组件准备等）
    3. 看起来更专业

    【返回值】SplashScreen对象 — 后续代码会调用它的update_status()来更新进度
    """
    splash = SplashScreen()
    splash.show()
    splash.update_status('正在初始化系统...', '加载核心组件', progress=8, log='应用启动')
    return splash


def _close_splash(splash):
    """
    【功能】安全地关闭启动画面窗口。

    【为什么要"安全"关闭？】
    启动画面可能包含动画效果（使用了vispy或Qt定时器）。
    如果直接调用close()，可能在对象销毁时触发定时器回调导致崩溃。
    所以先尝试调用cleanup()清理动画资源，再关闭窗口。
    使用try/except防止在清理过程中出现异常。
    """
    if splash is None:
        return
    cleanup = getattr(splash, 'cleanup', None)
    if callable(cleanup):
        try:
            cleanup()
        except (RuntimeError, AttributeError):
            pass
    try:
        splash.close()
    except (RuntimeError, AttributeError):
        pass


def run_app():
    """
    【功能】应用程序的主启动流程——这是程序真正的"入口函数"。

    【执行步骤详解】
    ┌─────────────────────────────────────────────────────────────┐
    │ 1. _configure_qt_runtime()   → 配置Qt/浏览器引擎参数        │
    │ 2. _install_qt_message_filter() → 安装日志过滤器（静音噪音）  │
    │ 3. _init_i18n()              → 初始化多语言支持              │
    │ 4. 创建QApplication对象      → Qt程序的"总管家"              │
    │ 5. 设置全局样式(字体/主题)    → 让界面看起来统一美观          │
    │ 6. 显示SplashScreen          → 启动动画画面                  │
    │ 7. _init_database_if_needed()→ 打开/创建数据库               │
    │ 8. 执行自动清理              → 删除过期的检测记录             │
    │ 9. 显示LoginDialog           → 登录窗口（等待用户输入）       │
    │10. 创建MainWindow            → 登录成功后的主工作界面         │
    │11. app.exec()                → 进入事件循环（程序开始运行）   │
    └─────────────────────────────────────────────────────────────┘

    【返回值】0=正常退出, 1=出错退出
    """
    _configure_qt_runtime()
    _install_qt_message_filter()
    _init_i18n()
    app_started_at = time.perf_counter()

    QApplication.setAttribute(Qt.AA_ShareOpenGLContexts)
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    app.setFont(QFont('Microsoft YaHei', 10))
    apply_theme(app)
    install_chinese_context_menu(app)
    install_input_wheel_guard(app)

    splash = _show_boot_splash()

    try:
        start = time.time()
        splash.update_status('正在打开本地数据库...', '应用 SQLite 加速参数', progress=24, log='数据库初始化开始')
        keyword_count, blacklist_count, whitelist_count = _init_database_if_needed()
        elapsed = time.time() - start
        splash.update_status(
            '数据库已就绪',
            f'关键词 {keyword_count} | 黑名单 {blacklist_count} | 白名单 {whitelist_count} | {elapsed:.2f} 秒',
            progress=66,
            log=f'数据库完成初始化，用时 {elapsed:.2f} 秒',
        )
        
        # 执行计划清理
        logger = get_logger(__name__)
        try:
            from cleanup_scheduler import run_scheduled_cleanup
            deleted = run_scheduled_cleanup()
            if deleted > 0:
                logger.info(f"自动清理完成，删除 {deleted} 条过期记录")
        except ImportError:
            pass
        except Exception as cleanup_exc:
            logger.warning(f"自动清理失败: {cleanup_exc}")
    except Exception as exc:
        logger.warning(f'数据库初始化失败: {exc}')
        splash.update_status(
            '数据库初始化失败',
            '程序将继续启动，但部分功能可能受限。',
            progress=66,
            log=f'数据库初始化异常: {exc}',
        )

    try:
        splash.update_status('正在加载登录界面...', '准备轻量化登录页', progress=84, log='导入登录对话框')
        from login import LoginDialog

        splash.update_status('启动完成', '打开登录窗口', progress=100, log='登录界面已就绪')
        QApplication.processEvents()
        _close_splash(splash)

        login = LoginDialog()
        if login.exec() != LoginDialog.Accepted:
            return 0

        username = login.username_edit.text()
        role = login.role

        splash = SplashScreen()
        splash.show()
        splash.update_status('登录成功', '正在加载主工作区', progress=92, log=f'已认证用户: {username}')

        from main_window import MainWindow
        main_window = MainWindow(username, role)

        splash.update_status('工作区已准备就绪', '欢迎回来', progress=100, log='主窗口创建完成')
        QApplication.processEvents()
        _close_splash(splash)
        main_window.show()
        record_metric('startup', 'boot_to_workspace', time.perf_counter() - app_started_at, {'user': username, 'role': role})
        return app.exec()
    except Exception as exc:
        logger = get_logger(__name__)
        logger.error(f'界面阶段启动失败: {exc}')
        _close_splash(splash)
        raise


def main():
    """
    【功能】命令行入口函数——Python解释器执行的第一个函数。

    【为什么需要单独包一层？】
    run_app()负责真正的启动逻辑，而main()在它外面再包一层异常处理：
    1. 如果run_app()内部出错，先打印完整的错误堆栈（给开发者看）
    2. 同时弹出一个中文错误提示框（给普通用户看）
    3. 返回退出码1（表示程序异常退出）

    【调用关系】
    Python解释器 → main() → run_app() → [各种初始化函数] → 程序界面

    【if __name__ == '__main__' 是什么意思？】
    这行代码确保：只有当你直接运行这个文件(python main.py)时才会执行main()。
    如果其他文件import了这个模块，下面的代码不会执行。
    """
    try:
        return run_app()
    except Exception as exc:
        import traceback
        traceback.print_exc()
        QMessageBox.critical(None, '启动错误', f'应用启动失败：{exc}')
        return 1


if __name__ == '__main__':
    sys.exit(main())
