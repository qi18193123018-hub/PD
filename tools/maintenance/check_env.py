import os
import sys

from qt_compat import QT_BINDING

print("Python可执行文件:", sys.executable)
print("Python ??:", sys.version)
print(f"?? Qt ??: {QT_BINDING}")

print("\nPython ??:")
for item in sys.path:
    print("  ", item)

print("\nPATH环境变量(前10项):")
for item in os.environ.get("PATH", "").split(os.pathsep)[:10]:
    print("  ", item)

try:
    qt_module = __import__(QT_BINDING)
    print(f"\n{QT_BINDING} ??:", qt_module.__file__)
except ImportError as exc:
    print("\nQt导入失败:", exc)

python_dir = os.path.dirname(sys.executable)
site_packages = os.path.join(python_dir, "Lib", "site-packages")
qt_dir = os.path.join(site_packages, "PySide6")
print("\nQt目录路径:", qt_dir)
print("??:", os.path.exists(qt_dir))
if os.path.exists(qt_dir):
    print("目录内容(前10项):")
    for name in os.listdir(qt_dir)[:10]:
        print("  ", name)
