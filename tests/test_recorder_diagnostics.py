"""跑轴记录切人耗时(扣掉 HUD 不在的演出时间)、自动 F 统计、两局 A/B 对比与复盘界面测试。"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.recorder import diagnostics, runs  # noqa: E402

TEAM = [
    {'i': 0, 'n': 'Augusta', 'cls': 'Augusta'},
    {'i': 1, 'n': 'Iuno', 'cls': 'Iuno'},
    {'i': 2, 'n': 'ShoreKeeper', 'cls': 'ShoreKeeper'},
]


def _write_jsonl(path, events):
    Path(path).write_text('\n'.join(json.dumps(e, ensure_ascii=False) for e in events) + '\n', encoding='utf-8')
    return runs.RunData(str(path))


class DiagnosticsTest(unittest.TestCase):
    def test_switch_timing_deducts_hud_hidden_animation(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = [
                {'e': 'start', 'v': 1, 'wall': 1000.0, 'local': '2026-11-29 10:00:00',
                 'task': 'AutoCombatTask', 'team': TEAM, 'size': [3840, 2160]},
                {'e': 'field', 't': 160.00, 'team': True, 'i': 2, 'cnt': 3},
                # 161.75 按下切人键, 161.77..164.97 放完大招/Q 动画 HUD 消失 3.20s, 期间连按 3 次 1
                {'e': 'in', 't': 161.75, 'a': 'key', 'k': '1'},
                {'e': 'field', 't': 161.77, 'team': False, 'i': -1, 'cnt': 0},
                {'e': 'in', 't': 162.50, 'a': 'key', 'k': '1'},
                {'e': 'in', 't': 163.50, 'a': 'key', 'k': '1'},
                {'e': 'in', 't': 164.50, 'a': 'key', 'k': '1'},
                # 164.97 HUD 回来仍是 2 号位, 165.06 成功切到 0 号位
                {'e': 'field', 't': 164.97, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'field', 't': 165.06, 'team': True, 'i': 0, 'cnt': 3},
                {'e': 'end', 't': 166.00, 'reason': 'done'},
            ]
            rd = _write_jsonl(Path(tmp, 'hidden_anim_switch.jsonl'), events)
            diag = diagnostics.analyze_run(rd)
            sw = diag['switches']
            self.assertEqual(sw['count'], 1)
            item = sw['items'][0]
            # 总墙钟 3.31s 扣掉 HUD 隐藏 3.20s -> 有效切人耗时 0.11s, 不记入隐身连按
            self.assertAlmostEqual(item['dur'], 0.11, delta=0.02)
            self.assertAlmostEqual(item.get('hidden_s', 0.0), 3.20, delta=0.02)
            self.assertEqual(item['presses'], 1)

    def test_switch_timing_normal_and_f_break_and_compare_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            events_a = [
                {'e': 'start', 'v': 1, 'wall': 1000.0, 'local': '2026-11-29 10:00:00',
                 'task': 'AutoCombatTask', 'team_dir': 'TestTeam', 'team_ver': '1.0.0', 'team': TEAM},
                {'e': 'field', 't': 0.0, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'in', 't': 1.0, 'a': 'key', 'k': '2'},
                {'e': 'in', 't': 1.2, 'a': 'key', 'k': '2'},
                {'e': 'field', 't': 1.6, 'team': True, 'i': 1, 'cnt': 3},
                {'e': 'in', 't': 1.65, 'a': 'key', 'k': 'f', 'src': 'CombatCheck.f_break'},
                {'e': 'field', 't': 4.0, 'team': True, 'i': 0, 'cnt': 3},
                {'e': 'field', 't': 8.0, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'field', 't': 12.0, 'team': True, 'i': 0, 'cnt': 3},
                {'e': 'field', 't': 16.0, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'log', 't': 2.0, 'l': 30, 'm': 'warn_a'},
                {'e': 'end', 't': 20.0, 'reason': 'done'},
            ]
            events_b = [
                {'e': 'start', 'v': 1, 'wall': 1001.0, 'local': '2026-11-29 10:10:00',
                 'task': 'AutoCombatTask', 'team_dir': 'TestTeam', 'team_ver': '1.0.1', 'team': TEAM},
                {'e': 'field', 't': 0.0, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'in', 't': 1.0, 'a': 'key', 'k': '2'},
                {'e': 'field', 't': 1.15, 'team': True, 'i': 1, 'cnt': 3},
                {'e': 'field', 't': 3.5, 'team': True, 'i': 0, 'cnt': 3},
                {'e': 'field', 't': 7.0, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'field', 't': 10.5, 'team': True, 'i': 0, 'cnt': 3},
                {'e': 'field', 't': 14.0, 'team': True, 'i': 2, 'cnt': 3},
                {'e': 'end', 't': 16.0, 'reason': 'done'},
            ]
            ra = _write_jsonl(Path(tmp, '20261129_100000_Test.jsonl'), events_a)
            rb = _write_jsonl(Path(tmp, '20261129_101000_Test.jsonl'), events_b)

            da = diagnostics.analyze_run(ra)
            self.assertEqual(da['switches']['count'], 1)
            self.assertAlmostEqual(da['switches']['total_s'], 0.60, delta=0.01)
            self.assertEqual(da['switches']['items'][0]['presses'], 2)
            self.assertEqual(da['f_break']['count'], 1)
            self.assertEqual(da['f_break']['switch_count'], 1)
            self.assertEqual(da['warns'], 1)

            diag_lines = diagnostics.format_diagnostics(ra, da)
            self.assertTrue(any('切人耗时' in line for line in diag_lines))
            self.assertTrue(any('自动F' in line for line in diag_lines))

            cmp_lines = diagnostics.compare_runs(ra, rb)
            cmp_text = '\n'.join(cmp_lines)
            self.assertIn('总时长(s)', cmp_text)
            self.assertIn('切人总耗时(s)', cmp_text)
            self.assertIn('切人平均(s)', cmp_text)
            self.assertIn('Augusta', cmp_text)


class RecorderTabCompareIntegrationTest(unittest.TestCase):
    @staticmethod
    def _write_run(path, team_ver, dur, switch_dur):
        lines = [
            {'e': 'start', 'v': 1, 'wall': 1700000000.0, 'local': '2026-11-29 10:00:00',
             'task': 'AutoCombatTask', 'team_dir': 'TestTeam', 'team_ver': team_ver,
             'team': TEAM, 'size': [3840, 2160], 'reads': True, 'logs': True},
            {'e': 'field', 't': 0.0, 'team': True, 'i': 2, 'cnt': 3},
            {'e': 'in', 't': 1.0, 'a': 'key', 'k': '2'},
            {'e': 'field', 't': round(1.0 + switch_dur, 3), 'team': True, 'i': 1, 'cnt': 3},
            {'e': 'field', 't': 6.0, 'team': True, 'i': 0, 'cnt': 3},
            {'e': 'field', 't': 10.0, 'team': True, 'i': 2, 'cnt': 3},
            {'e': 'end', 't': dur, 'reason': 'target enemy failed', 'field_seen': dur},
        ]
        Path(path).write_text('\n'.join(json.dumps(x, ensure_ascii=False) for x in lines) + '\n', encoding='utf-8')

    def test_recorder_tab_compare_page_and_summary_tooltip(self):
        from PySide6.QtWidgets import QApplication
        from src.recorder.RecorderTab import AxisRecorderTab

        app = QApplication.instance() or QApplication([])
        self.assertIsNotNone(app)

        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp, '20261129_100000_Augusta__Iuno__ShoreKeeper.jsonl')
            p2 = Path(tmp, '20261129_101500_Augusta__Iuno__ShoreKeeper.jsonl')
            self._write_run(p1, '1.0.0', 25.0, 0.80)
            self._write_run(p2, '1.0.1', 18.0, 0.15)

            tab = AxisRecorderTab(out_dir=tmp)
            try:
                # 紧凑时间线保持原 3 条泳道, 不加遥测泳道
                self.assertEqual([lane.kind for lane in tab.canvas.lanes], ['field', 'keys', 'alerts'])
                self.assertIn('切人耗时:', tab.summary.toolTip())

                # 切到两局对比页 (index 2) 生成对比表格与剪贴板文本
                tab._show_page(2)
                self.assertGreaterEqual(tab.compare_table.rowCount(), 9)
                self.assertIn('切人总耗时(s)', tab._compare_text)
                self.assertIn('Augusta', tab._compare_text)
            finally:
                tab.dispose()
                tab.close()

    def test_compare_base_never_current_run(self):
        """基准局(A)候选里不能有当前局: 刚打开、切换记录、新来一局都一样。"""
        from PySide6.QtWidgets import QApplication
        from src.recorder.RecorderTab import AxisRecorderTab

        QApplication.instance() or QApplication([])

        def candidates(tab):
            return [tab.compare_box.itemData(i) for i in range(tab.compare_box.count())]

        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp, '20261129_100000_Augusta__Iuno__ShoreKeeper.jsonl')
            p2 = Path(tmp, '20261129_101500_Augusta__Iuno__ShoreKeeper.jsonl')
            self._write_run(p1, '1.0.0', 25.0, 0.80)
            self._write_run(p2, '1.0.1', 18.0, 0.15)

            tab = AxisRecorderTab(out_dir=tmp)
            try:
                # 刚打开: 当前是最新一局, 基准默认是同队的上一局
                self.assertEqual(tab.run.path, str(p2))
                self.assertEqual(candidates(tab), [str(p1)])
                self.assertEqual(tab.compare_box.currentData(), str(p1))
                tab._show_page(2)
                self.assertIn('v1.0.0', tab._compare_text.splitlines()[0])
                self.assertIn('v1.0.1', tab._compare_text.splitlines()[1])

                # 在记录下拉框切到上一局: 候选换成另一局
                tab.run_box.setCurrentIndex(1)
                self.assertEqual(tab.run.path, str(p1))
                self.assertEqual(candidates(tab), [str(p2)])

                # 新来一局但没跟随(当前局不变): 候选里多出新的一局, 仍然没有当前局
                tab.follow.setChecked(False)
                p3 = Path(tmp, '20261129_103000_Augusta__Iuno__ShoreKeeper.jsonl')
                self._write_run(p3, '1.0.2', 20.0, 0.20)
                tab.refresh()
                self.assertEqual(tab.run.path, str(p1))
                self.assertCountEqual(candidates(tab), [str(p2), str(p3)])
            finally:
                tab.dispose()
                tab.close()


if __name__ == '__main__':
    unittest.main()
