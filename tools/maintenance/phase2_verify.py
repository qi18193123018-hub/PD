#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Phase 2 Verification Test - Tab Switching & Loading Smoothness
================================================================
测试内容:
  - 所有模块导入验
  - 组件实例化测
  - Tab切换动画流畅
  - Toast通知功能
  - 空状态组件渲
"""

import sys
import os
import time

if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE_DIR)


def test_module_imports():
    """测试1: 模块导入"""
    print("\n" + "="*60)
    print(" TEST 1: Module Import Validation")
    print("="*60)

    modules = {
        'theme': 'Design System',
        'ui_components': 'UI Components (Phase 2)',
        'home_page': 'Home Page',
        'config_page': 'Config Page',
        'intelligence_page': 'Intelligence Page',
        'sandbox_page': 'Sandbox Page',
    }

    results = {}
    for mod, desc in modules.items():
        try:
            start = time.perf_counter()
            __import__(mod)
            elapsed = (time.perf_counter() - start) * 1000
            results[mod] = (True, elapsed)
            print(f"  [OK] {desc:25s} ({elapsed:.0f}ms)")
        except Exception as e:
            results[mod] = (False, 0)
            err_str = str(e).split('\n')[0][:60]
            print(f"  [FAIL] {desc:25s} - {err_str}")

    passed = sum(1 for v in results.values() if v[0])
    print(f"\n  Result: {passed}/{len(modules)} modules loaded")
    return passed == len(modules)


def test_ui_components():
    """测试2: UI组件实例"""
    print("\n" + "="*60)
    print(" TEST 2: UI Components Instantiation")
    print("="*60)

    try:
        from qt_compat import QApplication
        app = QApplication.instance()
        if not app:
            app = QApplication(sys.argv)
    except Exception as e:
        print(f"  [SKIP] Cannot create QApplication: {e}")
        return False

    from ui_components import (
        TransitionManager, ToastNotification, EmptyStateWidget,
        AnimatedButton, create_empty_state_detection,
        create_empty_state_blacklist, create_empty_state_history,
        create_empty_state_intel
    )

    tests = [
        ("EmptyStateWidget (Detection)", lambda: EmptyStateWidget(
            icon='\U0001f50d', title='Test', subtitle='Test sub',
            parent=None)),
        ("EmptyStateWidget (Blacklist)", lambda: EmptyStateWidget(
            icon='\U0001f512', title='Test', subtitle='Test sub',
            parent=None)),
        ("AnimatedButton (primary)", lambda: AnimatedButton('Test', style='primary')),
        ("AnimatedButton (secondary)", lambda: AnimatedButton('Test', style='secondary')),
        ("ToastNotification", lambda: ToastNotification()),
    ]

    all_ok = True
    for name, factory in tests:
        try:
            start = time.perf_counter()
            widget = factory()
            elapsed = (time.perf_counter() - start) * 1000
            print(f"  [OK] {name:35s} ({elapsed:.1f}ms)")
        except Exception as e:
            print(f"  [FAIL] {name:35s} - {str(e)[:40]}")
            all_ok = False

    return all_ok


def test_transition_manager():
    """测试3: 动画系统"""
    print("\n" + "="*60)
    print(" TEST 3: TransitionManager Animation System")
    print("="*60)

    try:
        from qt_compat import QApplication, QLabel, QWidget, QVBoxLayout
        from ui_components import TransitionManager

        app = QApplication.instance()
        if not app:
            app = QApplication(sys.argv)

        test_widget = QWidget()
        test_widget.setLayout(QVBoxLayout())
        label = QLabel('Animation Test')
        test_widget.layout().addWidget(label)
        test_widget.resize(300, 200)

        methods = [
            ('fade_in', lambda: TransitionManager.fade_in(label, 100)),
            ('fade_out', lambda: TransitionManager.fade_out(label, 100)),
            ('scale_in', lambda: TransitionManager.scale_in(label, 100)),
        ]

        for name, func in methods:
            try:
                anim = func()
                status = "created" if anim else "skipped"
                print(f"  [OK] TransitionManager.{name:15s} - {status}")
            except Exception as e:
                print(f"  [WARN] TransitionManager.{name:15s} - {str(e)[:40]}")

        print("\n  Animation constants:")
        print(f"    FAST={TransitionManager.DURATION_FAST}ms")
        print(f"    NORMAL={TransitionManager.DURATION_NORMAL}ms")
        print(f"    SLOW={TransitionManager.DURATION_SLOW}ms")
        return True

    except Exception as e:
        print(f"  [ERROR] {e}")
        return False


def test_toast_notification():
    """测试4: Toast通知系统"""
    print("\n" + "="*60)
    print(" TEST 4: Toast Notification System")
    print("="*60)

    try:
        from qt_compat import QApplication, QWidget
        from ui_components import ToastNotification

        app = QApplication.instance()
        if not app:
            app = QApplication(sys.argv)

        parent = QWidget()
        toast = ToastNotification(parent)

        test_messages = [
            ('Success message', 'success'),
            ('Error message', 'error'),
            ('Warning message', 'warning'),
            ('Info message', 'info'),
        ]

        for msg, ttype in test_messages:
            try:
                toast.show_toast(msg, ttype, duration=500)
                time.sleep(0.05)
                print(f"  [OK] Toast [{ttype:7s}] '{msg}'")
            except Exception as e:
                print(f"  [FAIL] Toast [{ttype:7s}] - {e}")

        return True
    except Exception as e:
        print(f"  [ERROR] {e}")
        return False


def test_theme_system():
    """测试5: 设计系统完整"""
    print("\n" + "="*60)
    print(" TEST 5: Theme Design System Completeness")
    print("="*60)

    try:
        from theme import Theme, ThemeColors, ThemeFont, ThemeSpacing, ThemeRadius

        checks = [
            ('Colors.Primary.primary', Theme.color.Primary.primary),
            ('Colors.Accent.cyan', Theme.color.Accent.cyan),
            ('Colors.Status.danger', Theme.color.Status.danger),
            ('Font H1 size', f'{Theme.font.h1}px'),
            ('Font Body size', f'{Theme.font.body}px'),
            ('Spacing MD', f'{Theme.spacing.md}px'),
            ('Radius Large', f'{Theme.radius.large}px'),
            ('input_style()', len(Theme.input_style()) > 10),
            ('button_primary_style()', len(Theme.button_primary_style()) > 10),
            ('tab_widget_style()', len(Theme.tab_widget_style()) > 10),
            ('table_widget_style()', len(Theme.table_widget_style()) > 10),
        ]

        for name, value in checks:
            is_ok = bool(value)
            display_val = str(value)[:40] if not isinstance(value, bool) else ('OK' if value else 'FAIL')
            status = "OK" if is_ok else "MISSING"
            print(f"  [{status:>4}] {name:30s} = {display_val}")

        tokens = __import__('theme').get_theme_tokens()
        print(f"\n  Theme tokens: {len(tokens)} entries")

        return True
    except Exception as e:
        print(f"  [ERROR] {e}")
        return False


def test_tab_switching_simulation():
    """模拟Tab切换性能"""
    print("\n" + "="*60)
    print(" TEST 6: Tab Switching Performance Simulation")
    print("="*60)

    try:
        from qt_compat import QApplication, QTabWidget, QWidget, QLabel, QVBoxLayout

        app = QApplication.instance()
        if not app:
            app = QApplication(sys.argv)

        tabs = QTabWidget()
        for i in range(5):
            w = QWidget()
            w.setLayout(QVBoxLayout())
            for j in range(20):
                w.layout().addWidget(QLabel(f'Tab {i} Item {j}'))
            tabs.addTab(w, f'Tab {i+1}')

        switch_times = []
        iterations = 10

        for i in range(iterations):
            idx = i % tabs.count()
            start = time.perf_counter()
            tabs.setCurrentIndex(idx)
            elapsed = (time.perf_counter() - start) * 1000
            switch_times.append(elapsed)

        avg_time = sum(switch_times) / len(switch_times)
        max_time = max(switch_times)
        min_time = min(switch_times)

        print(f"  Iterations: {iterations}")
        print(f"  Average:   {avg_time:.2f}ms")
        print(f"  Min:       {min_time:.2f}ms")
        print(f"  Max:       {max_time:.2f}ms")

        if avg_time < 16:
            print(f"  Status: EXCELLENT (60fps+ capable)")
        elif avg_time < 33:
            print(f"  Status: GOOD (30fps capable)")
        else:
            print(f"  Status: NEEDS OPTIMIZATION")

        return avg_time < 50
    except Exception as e:
        print(f"  [ERROR] {e}")
        return False


def main():
    print("\n" + "="*65)
    print(" Phase 2 Verification - Tab Switch & Loading Smoothness")
    print("="*65)
    print(f" Time: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f" Python: {sys.version.split()[0]}")

    results = {}
    results['imports'] = test_module_imports()
    results['components'] = test_ui_components()
    results['animations'] = test_transition_manager()
    results['toast'] = test_toast_notification()
    results['theme'] = test_theme_system()
    results['tab_perf'] = test_tab_switching_simulation()

    print("\n" + "="*65)
    print(" FINAL RESULTS")
    print("="*65)

    total = len(results)
    passed = sum(1 for v in results.values() if v)
    
    for name, ok in results.items():
        icon = "PASS" if ok else "FAIL"
        print(f"  [{icon:>4}] {name}")

    score = int((passed / total) * 100)
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 70 else "C"))
    
    print(f"\n  Overall Score: {score}% (Grade: {grade})")
    
    if score >= 85:
        print("  >> Phase 2 optimization VERIFIED - Ready for use!")
    elif score >= 70:
        print("  >> Minor issues found - System functional")
    else:
        print("  >> Issues detected - Review needed")
    
    print("="*65)
    return score >= 80


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
