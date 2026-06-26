"""
关系图谱可视化模块。

本模块实现交互式关系图谱视图，用于展示URL之间的关联关系。

主要功能：
- 图节点可视化（URL、域名、IP、品牌等）
- 节点拖拽和缩放
- 力导向布局算法
- 节点点击交互
"""

from __future__ import annotations

import math
import os
from collections import Counter, deque
from typing import Dict

from qt_compat import QPointF, QRectF, QSize, QTimer, Qt, pyqtSignal
from qt_compat import QColor, QBrush, QPainter, QPen
from qt_compat import (
    QAction,
    QGraphicsEllipseItem,
    QGraphicsItem,
    QGraphicsLineItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QMenu,
)

try:
    from PySide6.QtSvg import QSvgGenerator  # type: ignore
except ImportError:
    try:
        from PyQt5.QtSvg import QSvgGenerator  # type: ignore
    except ImportError:
        QSvgGenerator = None


class GraphNodeItem(QGraphicsEllipseItem):
    def __init__(self, node, radius=26):
        super().__init__(-radius, -radius, radius * 2, radius * 2)
        self.node = node
        self.radius = radius
        self.setFlag(QGraphicsItem.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.ItemSendsGeometryChanges, True)
        self.setFlag(QGraphicsItem.ItemIsSelectable, True)
        self.setAcceptHoverEvents(True)
        self.edges = []
        glyph_map = {
            'url': 'URL',
            'domain': 'DOM',
            'brand': 'BR',
            'ip': 'IP',
            'keyword': 'KW',
            'content': 'TXT',
        }
        self.icon_label = QGraphicsSimpleTextItem(glyph_map.get(node.get('type'), 'N'), self)
        self.icon_label.setBrush(QBrush(QColor('#061320')))
        icon_font = self.icon_label.font()
        icon_font.setPointSize(9)
        icon_font.setBold(True)
        self.icon_label.setFont(icon_font)
        self.icon_label.setPos(-14, -11)
        self.label = QGraphicsSimpleTextItem(node.get('value', '')[:18], self)
        self.label.setBrush(QBrush(QColor('#eef8ff')))
        self.label.setPos(-radius, radius + 6)
        self._hover = False
        self._highlight = 0
        self._apply_style()

    def add_edge(self, edge):
        self.edges.append(edge)

    def set_highlight(self, level):
        self._highlight = level
        self._apply_style()

    def _apply_style(self):
        palette = {
            '高': QColor('#ff7d73'),
            '中': QColor('#ffc86b'),
            '低': QColor('#37b7ff'),
            '正常': QColor('#38e9c3'),
        }
        base = palette.get(self.node.get('risk', '低'), QColor('#8eb7de'))
        type_palette = {
            'brand': QColor('#ff8f80'),
            'domain': QColor('#4bc8ff'),
            'url': QColor('#58b8ff'),
            'ip': QColor('#a3b8ff'),
            'keyword': QColor('#ffd86d'),
            'content': QColor('#67f1ca'),
        }
        base = type_palette.get(self.node.get('type'), base)
        glow = QColor(base)
        glow.setAlpha(245 if self._hover else 190)
        if self._highlight == 3:
            self.setPen(QPen(QColor('#7effc4'), 3.4))
            glow = QColor('#2de1a7')
        elif self._highlight == 2:
            self.setPen(QPen(QColor('#fff0a0'), 3.2))
            glow = QColor('#ffd463')
        elif self._highlight == 1:
            self.setPen(QPen(QColor('#dff7ff'), 2.8))
        else:
            self.setPen(QPen(QColor('#dff7ff' if self._hover else '#8fd9ff'), 2.4 if self._hover else 1.3))
        self.setBrush(QBrush(glow))
        self.icon_label.setBrush(QBrush(QColor('#04111f' if self._hover else '#08213a')))

    def hoverEnterEvent(self, event):
        self._hover = True
        self._apply_style()
        super().hoverEnterEvent(event)

    def hoverLeaveEvent(self, event):
        self._hover = False
        self._apply_style()
        super().hoverLeaveEvent(event)

    def itemChange(self, change, value):
        if change == QGraphicsItem.ItemPositionHasChanged:
            for edge in self.edges:
                edge.update_position()
        return super().itemChange(change, value)


class GraphEdgeItem(QGraphicsLineItem):
    def __init__(self, source_item, target_item, edge_type='link'):
        super().__init__()
        self.source_item = source_item
        self.target_item = target_item
        self.edge_type = edge_type
        self.meta = {'source': source_item.node['id'], 'target': target_item.node['id'], 'type': edge_type}
        self._highlight = 0
        self.setZValue(-1)
        self.update_position()
        self.set_highlight(0)

    def set_highlight(self, level):
        self._highlight = int(level)
        if self._highlight == 2:
            self.setPen(QPen(QColor('#ffd463'), 3.4, Qt.SolidLine))
        elif self._highlight == 1:
            self.setPen(QPen(QColor('#8ce7ff'), 2.6, Qt.SolidLine))
        else:
            palette = {
                'resolve': QColor('#6f98ff'),
                'hosted_on': QColor('#63e8c4'),
                'mentions': QColor('#ff9e7b'),
                'brand_for': QColor('#ff7bb0'),
            }
            self.setPen(QPen(palette.get(self.edge_type, QColor('#285a82')), 1.5, Qt.SolidLine))

    def update_position(self):
        p1 = self.source_item.scenePos()
        p2 = self.target_item.scenePos()
        self.setLine(p1.x(), p1.y(), p2.x(), p2.y())


class InteractiveGraphView(QGraphicsView):
    nodeSelected = pyqtSignal(dict)
    nodeHovered = pyqtSignal(dict)
    nodeContextRequested = pyqtSignal(dict, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._scene = QGraphicsScene(self)
        self.setScene(self._scene)
        self._scene.nodes = []
        self._scene.edges = []
        self.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing | QPainter.SmoothPixmapTransform)
        self.setDragMode(QGraphicsView.RubberBandDrag)
        self.setViewportUpdateMode(QGraphicsView.BoundingRectViewportUpdate)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setResizeAnchor(QGraphicsView.AnchorUnderMouse)
        self.setBackgroundBrush(QBrush(QColor('#07172a')))
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.StrongFocus)
        self.viewport().setMouseTracking(True)
        self._nodes_by_id: Dict[str, GraphNodeItem] = {}
        self._edges = []
        self._adjacency = {}
        self._path_anchor = None
        self._path_timer = QTimer(self)
        self._path_timer.timeout.connect(self._advance_path_animation)
        self._path_sequence = []
        self._path_index = 0
        self._cluster_ring = None
        self._bubble = None
        self._snapshot = {}
        self._last_hover_id = None
        self._layout_cache = {}
        self._min_scale = 0.42
        self._max_scale = 3.4
        self._scene.setItemIndexMethod(QGraphicsScene.NoIndex)
        self._panning = False
        self._pan_origin = None

    def _fit_scene(self):
        rect = self._scene.itemsBoundingRect()
        if not rect.isValid() or rect.isNull():
            return
        self.resetTransform()
        self.fitInView(rect.adjusted(-40, -40, 40, 40), Qt.KeepAspectRatio)

    def _apply_zoom_factor(self, factor):
        current = max(abs(self.transform().m11()), 0.0001)
        if factor > 1.0:
            if current >= self._max_scale:
                return False
            target = min(self._max_scale, current * factor)
        else:
            min_limit = 0.05
            if current <= min_limit:
                return False
            target = max(min_limit, current * factor)
        self.scale(target / current, target / current)
        return True

    def zoom_in(self):
        return self._apply_zoom_factor(1.12)

    def zoom_out(self):
        return self._apply_zoom_factor(0.9)

    def reset_view(self):
        self._fit_scene()

    def clear_graph(self):
        self._path_timer.stop()
        self._scene.clear()
        self._scene.nodes = []
        self._scene.edges = []
        self._nodes_by_id.clear()
        self._edges.clear()
        self._adjacency = {}
        self._path_anchor = None
        self._path_sequence = []
        self._path_index = 0
        self._cluster_ring = None
        self._bubble = None
        self._snapshot = {}
        self._last_hover_id = None

    def cleanup(self):
        if hasattr(self, '_path_timer') and self._path_timer.isActive():
            self._path_timer.stop()

    def load_snapshot(self, snapshot):
        self.clear_graph()
        self._snapshot = snapshot or {}
        nodes = self._snapshot.get('nodes', [])
        edges = self._snapshot.get('edges', [])
        self._scene.nodes = list(nodes)
        self._scene.edges = list(edges)
        positions = self._build_layout(nodes, edges)
        for idx, node in enumerate(nodes):
            item = GraphNodeItem(node)
            px, py = positions.get(node['id'], (idx * 40.0, 0.0))
            item.setPos(QPointF(px, py))
            self._scene.addItem(item)
            self._nodes_by_id[node['id']] = item
            self._adjacency[node['id']] = set()
        for edge in edges:
            source = self._nodes_by_id.get(edge['source'])
            target = self._nodes_by_id.get(edge['target'])
            if not source or not target:
                continue
            edge_item = GraphEdgeItem(source, target, edge.get('type', 'link'))
            edge_item.meta = edge
            source.add_edge(edge_item)
            target.add_edge(edge_item)
            self._scene.addItem(edge_item)
            self._edges.append(edge_item)
            self._adjacency[edge['source']].add(edge['target'])
            self._adjacency[edge['target']].add(edge['source'])
        self._draw_cluster_ring(self._snapshot)
        self._fit_scene()

    def _build_layout(self, nodes, edges):
        node_ids = [node.get('id') for node in nodes if node.get('id')]
        if not node_ids:
            return {}
        edge_pairs = [(edge.get('source'), edge.get('target')) for edge in edges if edge.get('source') and edge.get('target')]
        signature = (tuple(node_ids), tuple(sorted(tuple(sorted(pair)) for pair in edge_pairs)))
        if signature in self._layout_cache:
            return self._layout_cache[signature]

        try:
            import networkx as nx

            graph = nx.Graph()
            graph.add_nodes_from(node_ids)
            graph.add_edges_from(edge_pairs)
            raw_pos = nx.spring_layout(graph, seed=17, k=max(0.9, 2.2 / max(len(node_ids), 1)), iterations=70)
            scale = max(220, min(580, 62 * len(node_ids)))
            positions = {node_id: (float(x) * scale, float(y) * scale) for node_id, (x, y) in raw_pos.items()}
        except Exception:
            count = max(1, len(node_ids))
            radius = max(180, 30 * count)
            positions = {
                node_id: (
                    math.cos((idx / count) * math.pi * 2) * radius,
                    math.sin((idx / count) * math.pi * 2) * radius,
                )
                for idx, node_id in enumerate(node_ids)
            }
        self._layout_cache[signature] = positions
        return positions

    def edge_legend(self):
        counts = Counter(edge.meta.get('type', 'link') for edge in self._edges)
        return dict(counts)

    def node_count(self):
        return len(self._scene.nodes) if hasattr(self._scene, 'nodes') else len(self._nodes_by_id)

    def edge_count(self):
        return len(self._scene.edges) if hasattr(self._scene, 'edges') else len(self._edges)

    def export_current_view_png(self, file_path):
        if not file_path:
            return False
        return self.grab().save(file_path, 'PNG')

    def _current_export_rect(self):
        view_rect = self.mapToScene(self.viewport().rect()).boundingRect()
        scene_rect = self._scene.itemsBoundingRect()
        if scene_rect.isValid() and not scene_rect.isNull():
            padded_scene_rect = scene_rect.adjusted(-36, -36, 36, 36)
            if view_rect.isValid() and not view_rect.isNull():
                clipped = view_rect.intersected(padded_scene_rect)
                if clipped.isValid() and not clipped.isNull():
                    return clipped
            return padded_scene_rect
        return view_rect if view_rect.isValid() and not view_rect.isNull() else QRectF()

    def export_current_view_svg(self, file_path):
        if not file_path or QSvgGenerator is None:
            return False
        rect = self._current_export_rect()
        if rect.isNull() or rect.width() <= 1 or rect.height() <= 1:
            return False

        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        generator = QSvgGenerator()
        generator.setFileName(file_path)
        viewport_size = self.viewport().size()
        target_size = QSize(
            max(int(viewport_size.width() or rect.width()), 960),
            max(int(viewport_size.height() or rect.height()), 640),
        )
        generator.setSize(target_size)
        generator.setViewBox(rect.toAlignedRect())
        generator.setTitle('PhishingDetector Graph View')
        generator.setDescription('Vector export of the current relationship graph viewport.')

        painter = QPainter(generator)
        try:
            painter.setRenderHints(QPainter.Antialiasing | QPainter.TextAntialiasing | QPainter.SmoothPixmapTransform)
            painter.fillRect(QRectF(0, 0, target_size.width(), target_size.height()), self.backgroundBrush())
            self._scene.render(
                painter,
                QRectF(0, 0, target_size.width(), target_size.height()),
                rect,
                Qt.KeepAspectRatio,
            )
        finally:
            painter.end()
        return os.path.exists(file_path) and os.path.getsize(file_path) > 0

    def set_multi_select_enabled(self, enabled):
        self.setDragMode(QGraphicsView.RubberBandDrag)

    def lock_selected_nodes(self):
        changed = 0
        for item in self._scene.selectedItems():
            if isinstance(item, GraphNodeItem):
                item.setFlag(QGraphicsItem.ItemIsMovable, False)
                changed += 1
        return changed

    def unlock_selected_nodes(self):
        changed = 0
        for item in self._scene.selectedItems():
            if isinstance(item, GraphNodeItem):
                item.setFlag(QGraphicsItem.ItemIsMovable, True)
                changed += 1
        return changed

    def highlight_selected_paths(self):
        selected = [item.node['id'] for item in self._scene.selectedItems() if isinstance(item, GraphNodeItem)]
        if len(selected) < 2:
            return 0
        self.reset_highlight(keep_cluster=True)
        painted = 0
        for start, end in zip(selected, selected[1:]):
            path = self._shortest_path(start, end)
            if not path:
                continue
            painted += 1
            for node_id in path:
                node = self._nodes_by_id.get(node_id)
                if node:
                    node.set_highlight(2)
            path_edges = set(zip(path, path[1:])) | set(zip(path[1:], path))
            for edge in self._edges:
                pair = (edge.meta['source'], edge.meta['target'])
                if pair in path_edges:
                    edge.set_highlight(2)
        return painted

    def wheelEvent(self, event):
        delta = event.angleDelta().y()
        if delta == 0:
            event.accept()
            return
        if delta > 0:
            self.zoom_in()
        else:
            self.zoom_out()
        event.accept()

    def mouseMoveEvent(self, event):
        if self._panning and self._pan_origin is not None:
            delta = event.pos() - self._pan_origin
            self._pan_origin = event.pos()
            self.horizontalScrollBar().setValue(self.horizontalScrollBar().value() - delta.x())
            self.verticalScrollBar().setValue(self.verticalScrollBar().value() - delta.y())
            event.accept()
            return
        item = self.itemAt(event.pos())
        if isinstance(item, QGraphicsSimpleTextItem):
            item = item.parentItem()
        if isinstance(item, GraphNodeItem):
            node_id = item.node.get('id')
            if node_id != self._last_hover_id:
                self._last_hover_id = node_id
                self._show_node_bubble(item)
                self.nodeHovered.emit(item.node)
        else:
            self._clear_node_bubble()
            self.nodeHovered.emit({})
            self._last_hover_id = None
        super().mouseMoveEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.RightButton:
            self._panning = True
            self._pan_origin = event.pos()
            self.setCursor(Qt.ClosedHandCursor)
            event.accept()
            return
        item = self.itemAt(event.pos())
        if isinstance(item, QGraphicsSimpleTextItem):
            item = item.parentItem()
        if isinstance(item, GraphNodeItem):
            self.nodeSelected.emit(item.node)
            if event.button() == Qt.RightButton:
                self._show_context_menu(item, event.globalPos())
                return
        super().mousePressEvent(event)

    def leaveEvent(self, event):
        self._last_hover_id = None
        self._clear_node_bubble()
        self.nodeHovered.emit({})
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.RightButton and self._panning:
            self._panning = False
            self._pan_origin = None
            self.setCursor(Qt.ArrowCursor)
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def _show_context_menu(self, item, global_pos):
        menu = QMenu(self)
        one_hop = QAction('高亮一跳邻居', menu)
        two_hop = QAction('高亮二跳邻居', menu)
        anchor = QAction('设为路径起点', menu)
        trace = QAction('追踪到当前节点', menu)
        reset = QAction('重置高亮', menu)
        one_hop.triggered.connect(lambda: self.highlight_neighbors(item.node['id'], depth=1))
        two_hop.triggered.connect(lambda: self.highlight_neighbors(item.node['id'], depth=2))
        anchor.triggered.connect(lambda: self.set_path_anchor(item.node['id']))
        trace.triggered.connect(lambda: self.trace_path_to(item.node['id']))
        reset.triggered.connect(self.reset_highlight)
        menu.addAction(one_hop)
        menu.addAction(two_hop)
        menu.addAction(anchor)
        menu.addAction(trace)
        menu.addSeparator()
        menu.addAction(reset)
        menu.exec_(global_pos)

    def set_path_anchor(self, node_id):
        self._path_anchor = node_id
        self.highlight_neighbors(node_id, depth=0)
        node = self._nodes_by_id.get(node_id)
        if node:
            self.nodeContextRequested.emit(node.node, 'anchor')

    def trace_path_to(self, target_id):
        if not self._path_anchor or self._path_anchor not in self._adjacency:
            return
        path = self._shortest_path(self._path_anchor, target_id)
        self.reset_highlight()
        if not path:
            return
        self._path_sequence = path
        self._path_index = 0
        self._path_timer.start(240)
        node = self._nodes_by_id.get(target_id)
        if node:
            self.nodeContextRequested.emit(node.node, 'path')

    def _advance_path_animation(self):
        if not self._path_sequence:
            self._path_timer.stop()
            return
        for item in self._nodes_by_id.values():
            if item._highlight != 3:
                item.set_highlight(0)
        for edge in self._edges:
            edge.set_highlight(0)
        active_nodes = self._path_sequence[: self._path_index + 1]
        for node_id in active_nodes:
            item = self._nodes_by_id.get(node_id)
            if item:
                item.set_highlight(2)
        active_pairs = set(zip(active_nodes, active_nodes[1:])) | set(zip(active_nodes[1:], active_nodes))
        for edge in self._edges:
            pair = (edge.meta['source'], edge.meta['target'])
            edge.set_highlight(2 if pair in active_pairs else 0)
        self._path_index += 1
        if self._path_index >= len(self._path_sequence):
            self._path_timer.stop()

    def highlight_neighbors(self, node_id, depth=1):
        self.reset_highlight(keep_cluster=True)
        if node_id not in self._nodes_by_id:
            return
        visited = {node_id}
        frontier = {node_id}
        self._nodes_by_id[node_id].set_highlight(2)
        for _ in range(depth):
            next_frontier = set()
            for current in frontier:
                for neighbor in self._adjacency.get(current, set()):
                    if neighbor not in visited:
                        visited.add(neighbor)
                        next_frontier.add(neighbor)
            frontier = next_frontier
        for neighbor in visited:
            if neighbor != node_id:
                self._nodes_by_id[neighbor].set_highlight(1)
        for edge in self._edges:
            if edge.meta['source'] in visited and edge.meta['target'] in visited:
                edge.set_highlight(1)

    def reset_highlight(self, keep_cluster=False):
        self._path_timer.stop()
        high_cluster_ids = {
            node['id'] for node in self._snapshot.get('nodes', []) if node.get('risk') == '高'
        } if keep_cluster else set()
        for item_id, item in self._nodes_by_id.items():
            item.set_highlight(3 if item_id in high_cluster_ids else 0)
        for edge in self._edges:
            edge.set_highlight(0)

    def _draw_cluster_ring(self, snapshot):
        high_risk = [self._nodes_by_id[node['id']] for node in snapshot.get('nodes', []) if node.get('risk') == '高' and node['id'] in self._nodes_by_id]
        if len(high_risk) < 2:
            return
        rect = None
        for item in high_risk:
            item.set_highlight(3)
            bound = item.sceneBoundingRect().adjusted(-18, -18, 18, 18)
            rect = bound if rect is None else rect.united(bound)
        self._cluster_ring = QGraphicsEllipseItem(rect)
        self._cluster_ring.setPen(QPen(QColor('#28f0b2'), 2.4, Qt.DashLine))
        self._cluster_ring.setBrush(QBrush(QColor(40, 240, 178, 26)))
        self._cluster_ring.setZValue(-2)
        self._scene.addItem(self._cluster_ring)

    def _show_node_bubble(self, item, prefix='节点详情'):
        self._clear_node_bubble()
        degree = len(self._adjacency.get(item.node.get('id'), set()))
        text = (
            f"{prefix}\n"
            f"类型：{item.node.get('type', '-')}\n"
            f"风险：{item.node.get('risk', '-')}\n"
            f"连接数：{degree}\n"
            f"值：{str(item.node.get('value', '-'))[:42]}"
        )
        bubble = QGraphicsRectItem()
        bubble.setPen(QPen(QColor('#6ddfff'), 1.4))
        bubble.setBrush(QBrush(QColor(7, 23, 42, 224)))
        bubble.setZValue(8)
        bubble.setAcceptedMouseButtons(Qt.NoButton)
        label = QGraphicsSimpleTextItem(text)
        label.setBrush(QBrush(QColor('#eef8ff')))
        label.setParentItem(bubble)
        font = label.font()
        font.setPointSize(9)
        label.setFont(font)
        label.setPos(10, 8)
        rect = label.boundingRect().adjusted(-6, -4, 16, 12)
        bubble.setRect(rect)
        bubble.setPos(item.scenePos() + QPointF(item.radius + 16, -item.radius))
        self._scene.addItem(bubble)
        self._bubble = bubble

    def _clear_node_bubble(self):
        if self._bubble is not None:
            try:
                self._scene.removeItem(self._bubble)
            except Exception:
                pass
            self._bubble = None

    def _shortest_path(self, start, target):
        queue = deque([(start, [start])])
        visited = {start}
        while queue:
            node_id, path = queue.popleft()
            if node_id == target:
                return path
            for neighbor in self._adjacency.get(node_id, set()):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))
        return []
