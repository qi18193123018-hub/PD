"""
品牌资产同步服务模块。

本模块实现后台自动同步品牌资产的功能，包括：
- 定时触发品牌资产爬取
- 后台线程执行同步任务
- 同步状态通知

用于保持品牌模板库的更新。
"""

import os
from qt_compat import QObject, QThread, QTimer, pyqtSignal

from brand_asset_crawler import BrandAssetCrawler


class _BrandSyncWorker(QObject):
    finished = pyqtSignal(str, int)
    failed = pyqtSignal(str)

    def __init__(self, interval_seconds):
        super().__init__()
        self.interval_seconds = interval_seconds
        self._stop_requested = False

    def stop(self):
        self._stop_requested = True

    def run(self):
        try:
            if self._stop_requested:
                self.failed.emit('品牌同步已取消')
                return
            crawler = BrandAssetCrawler(interval_seconds=self.interval_seconds, min_seed_count=5000, crawl_batch_size=12)
            if self._stop_requested:
                self.failed.emit('品牌同步已取消')
                return
            report_path, rows = crawler.crawl_once()
            if self._stop_requested:
                self.failed.emit('品牌同步已取消')
                return
            self.finished.emit(report_path, len(rows))
        except Exception as exc:
            self.failed.emit(str(exc))


class BrandSyncService(QObject):
    """后台品牌资产同步服务。"""

    syncStarted = pyqtSignal()
    syncFinished = pyqtSignal(str, int)
    syncFailed = pyqtSignal(str)

    def __init__(self, parent=None, interval_seconds=86400):
        super().__init__(parent)
        self.interval_seconds = max(3600, int(interval_seconds))
        self.timer = QTimer(self)
        self.timer.setInterval(self.interval_seconds * 1000)
        self.timer.timeout.connect(self.trigger_sync)
        self._thread = None
        self._worker = None

    def start(self, run_immediately=True):
        if run_immediately:
            self.trigger_sync()
        if not self.timer.isActive():
            self.timer.start()

    def stop(self):
        self.timer.stop()
        if self._worker is not None:
            try:
                self._worker.stop()
            except Exception:
                pass
        if self._thread is not None and self._thread.isRunning():
            self._thread.requestInterruption()
            self._thread.quit()
            remaining_ms = 6000
            while self._thread.isRunning() and remaining_ms > 0:
                wait_ms = min(250, remaining_ms)
                self._thread.wait(wait_ms)
                remaining_ms -= wait_ms
            if self._thread.isRunning():
                print('[WARN] brand sync thread still running during cleanup')
        if self._thread is not None and not self._thread.isRunning():
            self._cleanup_thread()

    def trigger_sync(self):
        if self._thread is not None and self._thread.isRunning():
            return
        self.syncStarted.emit()
        self._thread = QThread()
        self._worker = _BrandSyncWorker(self.interval_seconds)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.finished.connect(self._cleanup_thread)
        self._thread.start()

    def _on_finished(self, report_path, count):
        self.syncFinished.emit(report_path, count)

    def _on_failed(self, message):
        self.syncFailed.emit(message)

    def _cleanup_thread(self):
        self._worker = None
        self._thread = None

    def is_running(self):
        return self._thread is not None and self._thread.isRunning()
