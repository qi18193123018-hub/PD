#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
AI自动学习系统 - 混合批量测试与黑白名单管

功能
1. 批量检00条URL00钓鱼+100正常
2. 自动学习：检测结果为钓鱼 -> 加入黑名单；检测结果为正常 -> 加入白名
3. 合并4个库个库（黑名单、白名单
4. 生成详细测试报告
"""

import os
import sys
import io
import time
import datetime
import json
import sqlite3
from typing import Dict, List, Tuple, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from hybrid_detector import HybridDetector


class AutoLearningSystem:
    """AI自动学习系统"""
    
    def __init__(self):
        self.detector = HybridDetector()
        self.db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
        self.results = {
            'test_time': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'total_urls': 0,
            'correct_detections': 0,
            'false_positives': 0,
            'false_negatives': 0,
            'true_positives': 0,
            'true_negatives': 0,
            'precision': 0,
            'recall': 0,
            'f1_score': 0,
            'learning_stats': {
                'added_to_blacklist': 0,
                'added_to_whitelist': 0,
                'blacklist_before': 0,
                'whitelist_before': 0,
                'blacklist_after': 0,
                'whitelist_after': 0
            },
            'details': [],
            'performance_metrics': {
                'total_detection_time': 0,
                'avg_detection_time': 0,
                'total_learning_time': 0,
                'avg_learning_time': 0
            }
        }
        
    def load_test_urls(self) -> Dict[str, List[str]]:
        """加载测试URL数据"""
        urls = {'phishing': [], 'legitimate': []}
        test_file = os.path.join(os.path.dirname(__file__), 'test_mixed_urls_200.txt')
        
        if not os.path.exists(test_file):
            print(f"[ERROR] 测试文件不存 {test_file}")
            return urls
            
        current_category = None
        with open(test_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    if '钓鱼链接' in line:
                        current_category = 'phishing'
                    elif '正常链接' in line:
                        current_category = 'legitimate'
                    continue
                    
                if current_category and line.startswith('http'):
                    urls[current_category].append(line)
                    
        print(f"📊 加载测试数据:")
        print(f"   钓鱼链接: {len(urls['phishing'])} ")
        print(f"   正常链接: {len(urls['legitimate'])} ")
        return urls
    
    def get_blacklist_count(self) -> int:
        """获取黑名单总数（URL + 域名"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # 黑名单URL数量
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type IN ('blacklist_url', 'blacklist_domain')")
            count = cursor.fetchone()[0]
            
            conn.close()
            return count
        except Exception as e:
            print(f"[WARN] 获取黑名单数量失 {e}")
            return 0
    
    def get_whitelist_count(self) -> int:
        """获取白名单总数（域名）"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # 白名单域名数
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type = 'domain' AND risk_weight < 0")
            count = cursor.fetchone()[0]
            
            conn.close()
            return count
        except Exception as e:
            print(f"[WARN] 获取白名单数量失 {e}")
            return 0
    
    def add_to_blacklist(self, url: str, reason: str = "AI自动学习") -> bool:
        """
        将URL添加到黑名单
        
        参数:
            url: 要添加的URL
            reason: 添加原因
            
        返回:
            bool: 是否成功添加
        """
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # 提取域名
            domain = parsed.hostname or ''
            path = parsed.path or ''
            
            # 添加完整URL到黑名单URL
            cursor.execute("""
                INSERT OR IGNORE INTO feature_library
                (feature_type, feature_value, description, risk_weight, source, added_time)
                VALUES ('blacklist_url', ?, ?, 1.0, 'auto_learning', datetime('now'))
            """, (url.rstrip('/'), f"{reason}: {domain}{path}"))

            # 添加域名到黑名单域名
            if domain:
                cursor.execute("""
                    INSERT OR IGNORE INTO feature_library
                    (feature_type, feature_value, description, risk_weight, source, added_time)
                    VALUES ('blacklist_domain', ?, ?, 1.0, 'auto_learning', datetime('now'))
                """, (domain.lower(), f"{reason}: 域名 {domain}"))
            
            conn.commit()
            conn.close()
            
            print(f"   已加入黑名单: {url[:50]}")
            return True
            
        except Exception as e:
            print(f"   加入黑名单失 {e}")
            return False
    
    def add_to_whitelist(self, url: str, reason: str = "AI自动学习") -> bool:
        """
        将URL的域名添加到白名
        
        参数:
            url: 要添加的URL
            reason: 添加原因
            
        返回:
            bool: 是否成功添加
        """
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            
            domain = parsed.hostname or ''
            if not domain:
                return False
                
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # 添加域名到白名单（使用负权重表示安全
            cursor.execute("""
                INSERT OR IGNORE INTO feature_library
                (feature_type, feature_value, description, risk_weight, source, added_time)
                VALUES ('domain', ?, ?, -1.0, 'auto_learning', datetime('now'))
            """, (domain.lower(), f"{reason}: 安全域名 {domain}"))
            
            conn.commit()
            conn.close()
            
            print(f"   已加入白名单: {domain}")
            return True
            
        except Exception as e:
            print(f"   加入白名单失 {e}")
            return False
    
    def detect_and_learn(self, url: str, expected_type: str) -> Dict[str, Any]:
        """
        检测单个URL并根据结果自动学
        
        参数:
            url: 待检测URL
            expected_type: 预期类型 ('phishing' 'legitimate')
            
        返回:
            dict: 检测和学习结果
        """
        result = {
            'url': url,
            'expected_type': expected_type,
            'detected_type': None,
            'final_score': 0,
            'risk_level': '正常',
            'is_correct': False,
            'is_phishing': False,
            'detection_time_ms': 0,
            'learned': False,
            'added_to': None,
            'learning_action': None
        }
        
        # 执行检
        start_time = time.perf_counter()
        detection_result = self.detector.detect(url)
        detection_time = time.perf_counter() - start_time
        
        final_score = detection_result.get('final_score', 0)
        risk_level = detection_result.get('risk_level', '正常')
        
        is_phishing = final_score >= 0.72 or risk_level in (', ')
        
        result['detected_type'] = 'phishing' if is_phishing else 'legitimate'
        result['final_score'] = final_score
        result['risk_level'] = risk_level
        result['is_phishing'] = is_phishing
        result['detection_time_ms'] = round(detection_time * 1000, 2)
        result['is_correct'] = (is_phishing and expected_type == 'phishing') or \
                              (not is_phishing and expected_type == 'legitimate')
        
        # 自动学习逻辑
        learn_start = time.perf_counter()
        
        if is_phishing and expected_type == 'phishing':
            # 正确识别为钓- 学习并存入黑名单
            success = self.add_to_blacklist(url, reason=f"AI检 得分{final_score:.3f}, 风险{risk_level}")
            if success:
                result['learned'] = True
                result['added_to'] = 'blacklist'
                result['learning_action'] = 'add_to_blacklist'
                self.results['learning_stats']['added_to_blacklist'] += 1
                
        elif not is_phishing and expected_type == 'legitimate':
            # 正确识别为正- 学习并存入白名单
            success = self.add_to_whitelist(url, reason=f"AI检 得分{final_score:.3f}, 风险{risk_level}")
            if success:
                result['learned'] = True
                result['added_to'] = 'whitelist'
                result['learning_action'] = 'add_to_whitelist'
                self.results['learning_stats']['added_to_whitelist'] += 1
                
        elif is_phishing and expected_type == 'legitimate':
            # 误报（正常被误判为钓鱼）- 不学习，但记
            result['learning_action'] = 'false_positive_skip'
            
        else:
            # 漏报（钓鱼被误判为正常）- 不学习，但记
            result['learning_action'] = 'false_negative_skip'
        
        learning_time = time.perf_counter() - learn_start
        result['learning_time_ms'] = round(learning_time * 1000, 2)
        
        return result
    
    def run_batch_test(self, test_urls: Dict[str, List[str]], max_workers: int = 6) -> Dict[str, Any]:
        """
        执行混合批量测试
        
        参数:
            test_urls: 测试URL字典 {'phishing': [...], 'legitimate': [...]}
            max_workers: 最大并发数
            
        返回:
            dict: 测试结果
        """
        print("\n" + "="*80)
        print("🚀 开始混合批量测试与AI自动学习")
        print("="*80)
        
        # 记录学习前的黑白名单数量
        self.results['learning_stats']['blacklist_before'] = self.get_blacklist_count()
        self.results['learning_stats']['whitelist_before'] = self.get_whitelist_count()
        
        print(f"\n📊 学习前状态")
        print(f"   黑名单: {self.results['learning_stats']['blacklist_before']} 条")
        print(f"   白名单: {self.results['learning_stats']['whitelist_before']} 条")
        
        all_urls = []
        for url in test_urls.get('phishing', []):
            all_urls.append((url, 'phishing'))
        for url in test_urls.get('legitimate', []):
            all_urls.append((url, 'legitimate'))
            
        self.results['total_urls'] = len(all_urls)
        
        print(f"\n🎯 准备测试 {len(all_urls)} 条URL...")
        print(f"   并发线程 {max_workers}")
        
        total_start = time.perf_counter()
        
        # 使用线程池并发执
        batch_results = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_url = {
                executor.submit(self.detect_and_learn, url, expected): (url, expected)
                for url, expected in all_urls
            }
            
            completed = 0
            for future in as_completed(future_to_url):
                url, expected = future_to_url[future]
                try:
                    result = future.result()
                    batch_results.append(result)
                    completed += 1
                    
                    # 显示进度
                    status = " if result['is_correct'] else "
                    action = ""
                    if result['learned']:
                        action = f" 📚 已学{result['added_to']})"
                        
                    if completed % 20 == 0 or completed == len(all_urls):
                        print(f"   [{completed}/{len(all_urls)}] {status} {result['expected_type']:<12} | "
                              f"{result['url'][:45]:<45} | "
                              f"得分:{result['final_score']:.3f} | "
                              f"风险:{result['risk_level']:<6} | "
                              f"耗时:{result['detection_time_ms']:.1f}ms{action}")
                            
                except Exception as e:
                    print(f"   [{completed}] 检测失 {url} | 错误: {e}")
                    completed += 1
        
        total_time = time.perf_counter() - total_start
        
        # 记录学习后的黑白名单数量
        self.results['learning_stats']['blacklist_after'] = self.get_blacklist_count()
        self.results['learning_stats']['whitelist_after'] = self.get_whitelist_count()
        
        # 统计结果
        correct = sum(1 for r in batch_results if r['is_correct'])
        phishing_correct = sum(1 for r in batch_results if r['is_correct'] and r['expected_type'] == 'phishing')
        legitimate_correct = sum(1 for r in batch_results if r['is_correct'] and r['expected_type'] == 'legitimate')
        
        true_positives = phishing_correct
        false_positives = sum(1 for r in batch_results if not r['is_correct'] and r['expected_type'] == 'legitimate')
        false_negatives = sum(1 for r in batch_results if not r['is_correct'] and r['expected_type'] == 'phishing')
        true_negatives = legitimate_correct
        
        self.results['correct_detections'] = correct
        self.results['true_positives'] = true_positives
        self.results['true_negatives'] = true_negatives
        self.results['false_positives'] = false_positives
        self.results['false_negatives'] = false_negatives
        self.results['details'] = batch_results
        
        # 计算指标
        total = len(batch_results)
        self.results['overall_accuracy'] = round(correct / total * 100, 2) if total > 0 else 0
        
        if (true_positives + false_positives) > 0:
            self.results['precision'] = round(true_positives / (true_positives + false_positives) * 100, 2)
        if (true_positives + false_negatives) > 0:
            self.results['recall'] = round(true_positives / (true_positives + false_negatives) * 100, 2)
        if (self.results['precision'] + self.results['recall']) > 0:
            self.results['f1_score'] = round(
                2 * (self.results['precision'] * self.results['recall']) / 
                (self.results['precision'] + self.results['recall']), 2
            )
        
        # 性能指标
        total_detection_time = sum(r['detection_time_ms'] for r in batch_results)
        total_learning_time = sum(r.get('learning_time_ms', 0) for r in batch_results)
        
        self.results['performance_metrics']['total_detection_time'] = round(total_detection_time, 2)
        self.results['performance_metrics']['avg_detection_time'] = round(total_detection_time / total, 2) if total > 0 else 0
        self.results['performance_metrics']['total_learning_time'] = round(total_learning_time, 2)
        self.results['performance_metrics']['avg_learning_time'] = round(total_learning_time / total, 2) if total > 0 else 0
        self.results['performance_metrics']['total_time'] = round(total_time, 2)
        
        # 打印摘要
        print("\n" + "="*80)
        print("📊 测试完成！摘")
        print("="*80)
        print(f"\n🎯 检测精")
        print(f"   总体准确 {self.results['overall_accuracy']}% ({correct}/{total})")
        print(f"   精确(Precision): {self.results['precision']}%")
        print(f"   召回(Recall): {self.results['recall']}%")
        print(f"   F1分数: {self.results['f1_score']}%")
        print(f"   钓鱼识别 {phishing_correct}/{len(test_urls.get('phishing', []))} ({phishing_correct}%)")
        print(f"   正常识别 {legitimate_correct}/{len(test_urls.get('legitimate', []))} ({legitimate_correct}%)")
        
        print(f"\n📚 AI自动学习统计:")
        stats = self.results['learning_stats']
        print(f"   加入黑名单: {stats['added_to_blacklist']} 条")
        print(f"   加入白名单: {stats['added_to_whitelist']} 条")
        print(f"   黑名单变化: {stats['blacklist_before']} -> {stats['blacklist_after']} (+{stats['blacklist_after'] - stats['blacklist_before']})")
        print(f"   白名单变化: {stats['whitelist_before']} -> {stats['whitelist_after']} (+{stats['whitelist_after'] - stats['whitelist_before']})")
        
        print(f"\n⏱️  性能指标:")
        metrics = self.results['performance_metrics']
        print(f"   总耗时: {metrics['total_time']:.2f}s")
        print(f"   Average detection time: {metrics['avg_detection_time']:.2f}ms/item")
        print(f"   平均学习时间: {metrics['avg_learning_time']:.2f}ms/")
        print(f"   总检测时 {metrics['total_detection_time']/1000:.2f}s")
        print(f"   总学习时 {metrics['total_learning_time']/1000:.2f}s")
        
        return self.results
    
    def generate_report(self) -> str:
        """生成详细测试报告"""
        report = []
        report.append("="*100)
        report.append("🔍 钓鱼链接检测系"- AI自动学习与混合批量测试报)
        report.append("="*100)
        report.append("")
        
        # 基本信息
        report.append("📋 测试基本信息")
        report.append("-"*100)
        report.append(f"测试时间: {self.results['test_time']}")
        report.append(f"Python版本: {sys.version.split()[0]}")
        report.append(f"操作系统: {os.name}")
        report.append(f"测试数据: test_mixed_urls_200.txt (100钓鱼 + 100正常)")
        report.append("")
        
        # 检测精
        report.append("📊 检测精度测试结果")
        report.append("-"*100)
        report.append(f"总测试数: {self.results['total_urls']} ")
        report.append(f"正确检测: {self.results['correct_detections']} 条")
        report.append(f"总体准确率: {self.results.get('overall_accuracy', 0)}%")
        report.append(f"精确(Precision): {self.results.get('precision', 0)}%")
        report.append(f"召回(Recall): {self.results.get('recall', 0)}%")
        report.append(f"F1分数: {self.results.get('f1_score', 0)}%")
        report.append("")
        
        # 详细检测结果（0条）
        report.append("📝 详细检测结果（前50条）")
        report.append("-"*100)
        details = self.results.get('details', [])[:50]
        for detail in details:
            url_type = "钓鱼" if detail['expected_type'] == 'phishing' else "正常"
            status = "✅正确" if detail['is_correct'] else "❌错误"
            learned = "📚已学" if detail.get('learned') else ""
            report.append(
                f"{status} {url_type:<6} | {detail['url'][:40] if detail.get('url') else 'N/A':<40} | "
                f"预期:{detail['expected_type']:<10} | "
                f"实际:{detail.get('detected_type', 'N/A'):<10} | "
                f"得分:{detail.get('final_score', 0):.3f} | "
                f"风险:{detail.get('risk_level', 'N/A'):<6} | "
                f"{learned}"
            )
        if len(self.results.get('details', [])) > 50:
            report.append(f"... 还有 {len(self.results['details']) - 50} 条结果省...")
        report.append("")
        
        # AI学习统计
        report.append("🤖 AI自动学习统计")
        report.append("-"*100)
        stats = self.results.get('learning_stats', {})
        report.append(f"学习前黑名单: {stats.get('blacklist_before', 0)} ")
        report.append(f"学习后黑名单: {stats.get('blacklist_after', 0)} (+{stats.get('blacklist_after', 0) - stats.get('blacklist_before', 0)})")
        report.append(f"学习前白名单: {stats.get('whitelist_before', 0)} ")
        report.append(f"学习后白名单: {stats.get('whitelist_after', 0)} (+{stats.get('whitelist_after', 0) - stats.get('whitelist_before', 0)})")
        report.append(f"新加入黑名单: {stats.get('added_to_blacklist', 0)} ")
        report.append(f"新加入白名单: {stats.get('added_to_whitelist', 0)} ")
        report.append("")
        
        # 性能指标
        report.append("⏱️  性能指标")
        report.append("-"*100)
        metrics = self.results.get('performance_metrics', {})
        report.append(f"总测试时 {metrics.get('total_time', 0):.2f}s")
        report.append(f"平均检测时间: {metrics.get('avg_detection_time', 0):.2f}ms/条")
        report.append(f"平均学习时间: {metrics.get('avg_learning_time', 0):.2f}ms/")
        report.append(f"总检测耗时: {metrics.get('total_detection_time', 0)/1000:.2f}s")
        report.append(f"总学习耗时: {metrics.get('total_learning_time', 0)/1000:.2f}s")
        report.append("")
        
        # 总结与建
        report.append("💡 总结与优化建")
        report.append("="*100)
        
        suggestions = []
        
        accuracy = self.results.get('overall_accuracy', 0)
        if accuracy >= 90:
            suggestions.append("检测精度优秀 (>90%)，模型表现良好")
        elif accuracy >= 70:
            suggestions.append("⚠️ 检测精度一(70-90%)，可优化特征权重")
        else:
            suggestions.append("检测精度较(<70%)，需要重新训练或调整算法")
        
        precision = self.results.get('precision', 0)
        recall = self.results.get('recall', 0)
        
        if precision < 80:
            suggestions.append(f"⚠️ 精确率较低 ({precision}%)，存在较多误报，建议调整阈值")
        if recall < 80:
            suggestions.append(f"⚠️ 召回率较低 ({recall}%)，存在漏报，建议增加检测规则")
            
        avg_detect = metrics.get('avg_detection_time', 0)
        if avg_detect > 500:
            suggestions.append(f"⚠️ 检测速度较慢 ({avg_detect:.0f}ms)，建议优化算法或增加缓存")
        else:
            suggestions.append(f"检测速度良好 ({avg_detect:.0f}ms)，用户体验良好")
        
        added_black = stats.get('added_to_blacklist', 0)
        added_white = stats.get('added_to_whitelist', 0)
        suggestions.append(f"📚 AI学习效果: 新增黑名单 {added_black} 条，新增白名单 {added_white} 条")
        
        for suggestion in suggestions:
            report.append(suggestion)
        
        report.append("")
        report.append("="*100)
        report.append("📝 报告生成完成")
        report.append("="*100)
        
        return "\n".join(report)
    
    def save_report(self, filename: str = None) -> str:
        """保存测试报告和数"""
        if not filename:
            timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'ai_learning_test_report_{timestamp}.txt'
            
        filepath = os.path.join(os.path.dirname(__file__), filename)
        report_content = self.generate_report()
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(report_content)
            
        print(f"\n测试报告已保存到: {filepath}")
        print(f"   文件大小: {os.path.getsize(filepath)/1024:.1f} KB")
        
        # 同时保存JSON格式的原始数
        json_filename = filename.replace('.txt', '_data.json')
        json_filepath = os.path.join(os.path.dirname(__file__), json_filename)
        
        with open(json_filepath, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, ensure_ascii=False, indent=2, default=str)
            
        print(f"原始数据已保存到: {json_filepath}")
        
        return filepath


def main():
    """主函"""
    print("\n" + "🚀"*30)
    print("\n🤖 钓鱼链接检测系"- AI自动学习与批量测试工)
    print("🚀"*30 + "\n")
    
    system = AutoLearningSystem()
    
    try:
        # 1. 加载测试数据
        test_urls = system.load_test_urls()
        
        if not test_urls['phishing'] or not test_urls['legitimate']:
            print("[ERROR] 测试数据加载失败")
            return 1
        
        # 2. 执行批量测试和自动学
        results = system.run_batch_test(test_urls, max_workers=6)
        
        # 3. 生成并保存报
        filepath = system.save_report()
        
        print("\n" + "="*100)
        print("🎉 测试完成")
        print("="*100)
        print(f"\n📄 详细报告已保存至: {filepath}")
        print(f"📊 黑白名单已更新，可在系统中查")
        print("="*100 + "\n")
        
        return 0
        
    except KeyboardInterrupt:
        print("\n\n⚠️ 用户中断测试")
        return 1
    except Exception as e:
        print(f"\n\n测试过程出错: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
