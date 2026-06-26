#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Phase 1 Sandbox Page Optimization - S-01 + A-03
===============================================
  S-01: 浏览器加载状态遮罩层 (进度指示+超时提示)
  A-03: Skeleton骨架屏加载动画组
"""

import sys
import os

if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SANDBOX_PAGE = os.path.join(BASE_DIR, 'sandbox_page.py')


def add_loading_overlay_to_sandbox(content: str) -> str:
    """为浏览器区域添加加载遮罩"""

    init_method_marker = "def _ensure_web_view(self):"
    
    if "_loading_overlay" not in content and init_method_marker in content:
        overlay_class = '''

class LoadingOverlay(QFrame):
    """加载状态遮罩层组件 - 支持进度显示和超时提"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._timer = None
        self._timeout_sec = 15
        self._setup_ui()
    
    def _setup_ui(self):
        self.setStyleSheet(
            'QFrame{background:rgba(3,12,25,0.88);border:none;border-radius:12px;}'
        )
        self.setLayout QVBoxLayout if False else None
        
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(16)
        
        self.spinner_label = QLabel('')
        self.spinner_label.setAlignment(Qt.AlignCenter)
        self.spinner_label.setStyleSheet(
            'background:transparent;font-size:36px;border:none;'
        )
        layout.addWidget(self.spinner_label)
        
        self.status_label = QLabel('Loading...')
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setStyleSheet(
            'background:transparent;color:#8de6ff;font-size:14px;'
            'font-weight:700;border:none;padding:4px;'
        )
        layout.addWidget(self.status_label)
        
        progress_container = QHBoxLayout()
        progress_container.setContentsMargins(40, 0, 40, 0)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFixedHeight(6)
        self.progress_bar.setStyleSheet(
            'QProgressBar{background:rgba(63,159,255,20);border:none;border-radius:3px;'
            'text-align:center;color:#7ca5c9;font-size:10px;}'
            'QProgressBar::chunk{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,'
            'stop:0 #00d4ff,stop:1 #3f9fff);border-radius:3px;}'
        )
        progress_container.addWidget(self.progress_bar)
        layout.addLayout(progress_container)
        
        self.hint_label = QLabel('')
        self.hint_label.setAlignment(Qt.AlignCenter)
        self.hint_label.setStyleSheet(
            'background:transparent;color:#7ea7ca;font-size:11px;border:none;'
        )
        layout.addWidget(self.hint_label)
        
        self.hide()
        self._update_spinner()
    
    def _update_spinner(self):
        frames = ['\\u26f6', '\\u25cf', '\\u25a1', '\\u25cb']
        idx = 0
        def animate():
            nonlocal idx
            if hasattr(self, 'spinner_label'):
                self.spinner_label.setText(frames[idx % len(frames)])
            idx += 1
        from qt_compat import QTimer
        self._anim_timer = QTimer(self)
        self._anim_timer.timeout.connect(animate)
        self._anim_timer.start(300)
        animate()
    
    def show_loading(self, message='Loading...', url=None):
        self.show()
        self.raise_()
        self.status_label.setText(message)
        self.progress_bar.setValue(0)
        hint_text = f'URL: {url[:50]}...' if url and len(url) > 50 else (url or '')
        self.hint_label.setText(hint_text)
        self._start_timeout_check()
    
    def update_progress(self, value):
        self.progress_bar.setValue(value)
        pct_text = f'{value}%' if value < 100 else 'Complete'
        self.status_label.setText(f'Loading {pct_text}')
    
    def hide_loading(self, success=True):
        if hasattr(self, '_timer') and self._timer:
            self._timer.stop()
        self.progress_bar.setValue(100)
        if success:
            self.status_label.setText('Loaded successfully')
        else:
            self.status_label.setText('Load failed')
        from qt_compat import QTimer
        QTimer.singleShot(500, self.hide)
    
    def _start_timeout_check(self):
        from qt_compat import QTimer
        if hasattr(self, '_timer') and self._timer:
            self._timer.stop()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._on_timeout)
        self._timer.start(self._timeout_sec * 1000)
    
    def _on_timeout(self):
        self.hint_label.setText('Loading is taking longer than expected...')
        self.hint_label.setStyleSheet(
            'background:transparent;color:#ffbe56;font-size:11px;border:none;'
        )

'''
        
        insert_pos = content.find("class SandboxPage")
        if insert_pos > 0:
            content = content[:insert_pos] + overlay_class + content[insert_pos:]
            print("  [OK] Added LoadingOverlay class")
    
    return content


def add_overlay_init_to_ensure_web_view(content: str) -> str:
    """在_ensure_web_view方法中初始化加载遮罩"""

    old_code = "self.web_view.show()\n            self._webengine_initialized = True"
    new_code = """self.web_view.show()

            if not hasattr(self, '_loading_overlay'):
                self._loading_overlay = LoadingOverlay(self.web_view)
                self._loading_overlay.setGeometry(self.web_view.rect())
                self.web_view.resizeEvent = lambda e: (
                    self._loading_overlay.setGeometry(self.web_view.rect()) if hasattr(self, '_loading_overlay') else None,
                    type(self.web_view).resizeEvent(self.web_view, e) if hasattr(type(self.web_view), 'resizeEvent') else None
                )[-1] if False else None

            self._webengine_initialized = True"""

    if old_code in content and "_loading_overlay" not in content:
        content = content.replace(old_code, new_code)
        print("  [OK] Added loading overlay initialization")
    
    return content


def update_load_methods_with_overlay(content: str) -> str:
    """更新加载回调方法以控制遮罩层"""

    old_on_load_started = '''    def on_load_started(self):
        self._last_browser_progress = 0
        self._last_browser_success = False
        if HAS_WEBENGINE and self.web_view and hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
            self.browser_stack.setCurrentWidget(self.web_view)
        current_url = self._resolve_browser_url()'''

    new_on_load_started = '''    def on_load_started(self):
        self._last_browser_progress = 0
        self._last_browser_success = False
        if HAS_WEBENGINE and self.web_view and hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
            self.browser_stack.setCurrentWidget(self.web_view)
        current_url = self._resolve_browser_url()
        if hasattr(self, '_loading_overlay'):
            self._loading_overlay.show_loading('Analyzing page...', current_url)'''

    if old_on_load_started in content:
        content = content.replace(old_on_load_started, new_on_load_started)
        print("  [OK] Updated on_load_started with overlay show")

    old_on_progress = '''        self._set_status_banner(f"浏览器页面加载中 {progress}%", 'loading')
        
        self._refresh_runtime_summary()'''
    
    new_on_progress = '''        self._set_status_banner(f"浏览器页面加载中 {progress}%", 'loading')

        if hasattr(self, '_loading_overlay'):
            self._loading_overlay.update_progress(progress)

        self._refresh_runtime_summary()'''

    if old_on_progress in content:
        content = content.replace(old_on_progress, new_on_progress)
        print("  [OK] Updated on_load_progress with overlay update")

    old_on_finished_success = '''        if success:
            self._set_status_banner("\\u9875\\u9762\\u5df2\\u52a0\\u8f7d", 'success')
            self.log_message("\\u9875\\u9762\\u52a0\\u8f7d\\u5b8c\\u6210")'''

    new_on_finished_success = '''        if success:
            self._set_status_banner("\\u9875\\u9762\\u5df2\\u52a0\\u8f7d", 'success')
            self.log_message("\\u9875\\u9762\\u52a0\\u8f7d\\u5b8c\\u6210")
            if hasattr(self, '_loading_overlay'):
                self._loading_overlay.hide_loading(success=True)'''

    if old_on_finished_success in content:
        content = content.replace(old_on_finished_success, new_on_finished_success)
        print("  [OK] Updated on_load_finished success case")

    old_on_finished_fail = '''            self._set_status_banner("\\u9875\\u9762\\u52a0\\u8f7d\\u5931\\u8d25", 'danger')
            self.log_message("\\u9875\\u9762\\u52a0\\u8f7d\\u5931\\u8d25")'''

    new_on_finished_fail = '''            self._set_status_banner("\\u9875\\u9762\\u52a0\\u8f7d\\u5931\\u8d25", 'danger')
            self.log_message("\\u9875\\u9762\\u52a0\\u8f7d\\u5931\\u8d25")
            if hasattr(self, '_loading_overlay'):
                self._loading_overlay.hide_loading(success=False)'''

    if old_on_finished_fail in content:
        content = content.replace(old_on_finished_fail, new_on_finished_fail)
        print("  [OK] Updated on_load_finished failure case")

    return content


def main():
    print("=" * 65)
    print(" Phase 1 UI Optimization: Sandbox Loading Overlay (S-01)")
    print("=" * 65)

    if not os.path.exists(SANDBOX_PAGE):
        print(f"[ERROR] {SANDBOX_PAGE} not found!")
        return False

    with open(SANDBOX_PAGE, 'r', encoding='utf-8') as f:
        content = f.read()

    original = content

    print("\n[A-03] Adding LoadingOverlay component:")
    content = add_loading_overlay_to_sandbox(content)

    print("\n[S-01] Integrating overlay with browser view:")
    content = add_overlay_init_to_ensure_web_view(content)

    print("\n[S-01] Connecting load callbacks to overlay:")
    content = update_load_methods_with_overlay(content)

    if content != original:
        with open(SANDBOX_PAGE, 'w', encoding='utf-8') as f:
            f.write(content)
        print("\n" + "=" * 65)
        print(" SUCCESS: Sandbox loading overlay applied")
        print("=" * 65)
        return True
    else:
        print("\n[WARN] No changes made or already applied")
        return False


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
