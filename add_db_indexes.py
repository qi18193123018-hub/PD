#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""为现有数据库添加性能优化索引"""
import os
import sys
import sqlite3

script_dir = os.path.dirname(os.path.abspath(__file__))
db_path = os.path.join(script_dir, 'phishing.db')

if not os.path.exists(db_path):
    print(f"Database not found: {db_path}")
    sys.exit(1)

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

indexes = [
    ('idx_feature_library_type_weight', 'feature_library(feature_type, risk_weight DESC)'),
    ('idx_feature_library_type_risk', 'feature_library(feature_type, risk_weight)'),
]

for idx_name, idx_def in indexes:
    try:
        cursor.execute(f'CREATE INDEX IF NOT EXISTS {idx_name} ON {idx_def}')
        print(f"  [OK] Created index: {idx_name}")
    except sqlite3.Error as e:
        print(f"  [SKIP] {idx_name}: {e}")

conn.commit()

cursor.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='feature_library'")
existing = [r[0] for r in cursor.fetchall()]
print(f"\n  feature_library indexes: {len(existing)}")
for idx in sorted(existing):
    if idx.startswith('sqlite_'):
        continue
    cursor.execute(f"EXPLAIN QUERY PLAN SELECT id FROM feature_library WHERE feature_type='keyword' AND risk_weight > 0 ORDER BY risk_weight DESC LIMIT 10")
    plan = cursor.fetchall()
    using_idx = any(idx in str(p) for p in plan)
    marker = ' *USING*' if using_idx else ''
    print(f"    - {idx}{marker}")

conn.close()
print("\nDone.")
