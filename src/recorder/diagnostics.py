"""跑轴记录切人/自动F诊断与两局 A/B 对比。不依赖 Qt, 不改动 JSONL 采集格式。"""
import statistics

from .runs import HUD_HIDDEN


def _is_f_break_event(event):
    if str(event.get('k', '')).lower() != 'f':
        return False
    if event.get('a') not in ('key', 'kd'):
        return False
    joined = ' '.join(str(event.get(k) or '') for k in ('src', 'src2', 'via')).lower()
    return 'f_break' in joined or 'combatcheck' in joined


def _hud_hidden_overlap(run, t0, t1):
    """计算 [t0, t1] 区间内与 HUD_HIDDEN 段落重合的总秒数(例如大招/过场演出时间)。"""
    if t1 <= t0:
        return 0.0
    hidden = 0.0
    for span in getattr(run, 'field', ()):
        if span.t0 >= t1:
            break
        if span.value == HUD_HIDDEN and span.t1 > t0:
            hidden += min(t1, span.t1) - max(t0, span.t0)
    return hidden


def _analyze_switches(run):
    """统计切人(按 1/2/3 到目标角色上场)的有效耗时(扣掉 HUD 不在的演出时间)。"""
    events = sorted(
        (e for e in run.events if e.get('e') in ('in', 'field')),
        key=lambda e: e.get('t', 0),
    )
    switches = []
    pending = None
    cur_field = None
    for e in events:
        t = e['t']
        if e['e'] == 'in':
            if e.get('a') not in ('key', 'kd') or e.get('si'):
                continue
            key = str(e.get('k', ''))
            if key not in ('1', '2', '3', '4'):
                continue
            target = int(key) - 1
            if cur_field is not None and cur_field[0] and cur_field[1] == target:
                continue
            visible = cur_field[0] if cur_field is not None else (run.slot_at(t) != HUD_HIDDEN)
            expired = (
                pending is None
                or pending['to'] != target
                or max(0.0, (t - pending['t0']) - _hud_hidden_overlap(run, pending['t0'], t)) > 4.0
            )
            if expired:
                pending = {
                    't0': t,
                    'from': cur_field[1] if cur_field and cur_field[0] else run.owner_at(t),
                    'to': target,
                    'presses': 1 if visible else 0,
                }
            elif visible:
                pending['presses'] += 1
        else:
            state = (bool(e.get('team')), int(e.get('i', -1)))
            if pending and state[0] and state[1] == pending['to']:
                hidden_s = _hud_hidden_overlap(run, pending['t0'], t)
                dur = max(0.0, (t - pending['t0']) - hidden_s)
                if 0 <= dur <= 4.0:
                    item = {
                        't': pending['t0'],
                        't1': t,
                        'from': pending['from'],
                        'to': pending['to'],
                        'dur': dur,
                        'presses': max(1, pending['presses']),
                    }
                    if hidden_s > 0.01:
                        item['hidden_s'] = round(hidden_s, 3)
                    switches.append(item)
                pending = None
            cur_field = state

    total_s = sum(s['dur'] for s in switches)
    avg_s = total_s / len(switches) if switches else 0.0
    slowest = sorted(switches, key=lambda s: s['dur'], reverse=True)[:3]
    return {
        'count': len(switches),
        'total_s': total_s,
        'avg_s': avg_s,
        'items': switches,
        'slowest': slowest,
    }


def _analyze_f_break(run, switches):
    """统计 CombatCheck.f_break / 自动 F 的按键次数、总跨度与切人期间白按 F。"""
    f_events = [e for e in run.events if e.get('e') == 'in' and _is_f_break_event(e)]
    if not f_events:
        return {'count': 0, 'total_s': 0.0, 'switch_count': 0, 'switch_s': 0.0}
    clusters = []
    cur = [f_events[0]['t'], f_events[0]['t'], 1]
    for e in f_events[1:]:
        t = e['t']
        if t - cur[1] <= 0.45:
            cur[1] = t
            cur[2] += 1
        else:
            clusters.append(cur)
            cur = [t, t, 1]
    clusters.append(cur)

    def _span_dur(t0, t1):
        return max(0.12, (t1 - t0) + 0.12)

    total_s = sum(_span_dur(a, b) for a, b, _ in clusters)
    sw_windows = [(s['t'] - 0.15, s['t1'] + 0.25) for s in switches['items']]
    sw_count = 0
    sw_s = 0.0
    for a, b, cnt in clusters:
        if any(a <= w1 and b >= w0 for w0, w1 in sw_windows):
            sw_count += cnt
            sw_s += _span_dur(a, b)
    return {
        'count': len(f_events),
        'total_s': total_s,
        'switch_count': sw_count,
        'switch_s': sw_s,
    }


def analyze_run(run):
    """对单局 RunData 执行切人耗时与自动 F 统计, 返回结构化字典。"""
    switches = _analyze_switches(run)
    f_break = _analyze_f_break(run, switches)
    warns = sum(1 for e in run.logs if (e.get('l') or 0) == 30)
    errors = sum(1 for e in run.logs if (e.get('l') or 0) >= 40)
    return {
        'switches': switches,
        'f_break': f_break,
        'warns': warns,
        'errors': errors,
    }


def format_diagnostics(run, diag):
    """把 analyze_run 结果格式化成简洁的中文摘要行。"""
    lines = []
    sw = diag['switches']
    if sw['count']:
        top = ', '.join(
            f"{s['t']:.1f}s {run.char_name(s['from'])}->{run.char_name(s['to'])} {s['dur']:.2f}s(x{s['presses']})"
            for s in sw['slowest']
        )
        lines.append(
            f"切人耗时: {sw['count']} 次共 {sw['total_s']:.2f}s(均 {sw['avg_s']:.2f}s); 最慢: {top}"
        )
    fb = diag['f_break']
    if fb['count']:
        extra = f", 其中切人期占 {fb['switch_s']:.2f}s({fb['switch_count']} 下)" if fb['switch_count'] else ''
        lines.append(f"自动F(f_break): {fb['count']} 下约 {fb['total_s']:.2f}s{extra}")
    return lines


def compare_runs(run_a, run_b, lap_slot_a=None, lap_slot_b=None):
    """生成两局记录的 A/B 指标对比文本行列表。"""
    def _pack(run, slot):
        slot = slot if slot is not None else run.default_lap_slot()
        laps = run.laps(slot) if slot is not None else []
        durs = [d for _, d in laps]
        mean_lap = sum(durs) / len(durs) if durs else None
        med_lap = statistics.median(durs) if durs else None
        ver = run.header.get('team_ver') or '-'
        name = f"{run.header.get('team_dir') or 'unknown'} v{ver}"
        return {
            'name': name,
            'laps': len(laps),
            'mean_lap': mean_lap,
            'med_lap': med_lap,
            'diag': analyze_run(run),
            'stats': run.char_stats(),
        }

    a = _pack(run_a, lap_slot_a)
    b = _pack(run_b, lap_slot_b)
    da, db = a['diag'], b['diag']
    lines = [
        f"对比 A: {a['name']} ({run_a.duration:.2f}s, {run_a.reason})",
        f"对比 B: {b['name']} ({run_b.duration:.2f}s, {run_b.reason})",
        '',
        f"{'指标':<18} {'A':>14} {'B':>14} {'变化(B-A)':>14}",
        '-' * 64,
        f"{'总时长(s)':<18} {run_a.duration:>14.2f} {run_b.duration:>14.2f} {run_b.duration - run_a.duration:>+14.2f}",
        f"{'完整圈数':<18} {a['laps']:>14d} {b['laps']:>14d} {b['laps'] - a['laps']:>+14d}",
    ]
    if a['mean_lap'] is not None and b['mean_lap'] is not None:
        lines.append(
            f"{'平均圈速(s)':<18} {a['mean_lap']:>14.2f} {b['mean_lap']:>14.2f} "
            f"{b['mean_lap'] - a['mean_lap']:>+14.2f}"
        )
        lines.append(
            f"{'中位圈速(s)':<18} {a['med_lap']:>14.2f} {b['med_lap']:>14.2f} "
            f"{b['med_lap'] - a['med_lap']:>+14.2f}"
        )
    lines.extend([
        f"{'切人总耗时(s)':<17} {da['switches']['total_s']:>14.2f} {db['switches']['total_s']:>14.2f} "
        f"{db['switches']['total_s'] - da['switches']['total_s']:>+14.2f}",
        f"{'切人平均(s)':<18} {da['switches']['avg_s']:>14.2f} {db['switches']['avg_s']:>14.2f} "
        f"{db['switches']['avg_s'] - da['switches']['avg_s']:>+14.2f}",
        f"{'切人次数':<18} {da['switches']['count']:>14d} {db['switches']['count']:>14d} "
        f"{db['switches']['count'] - da['switches']['count']:>+14d}",
        f"{'自动F耗时(s)':<17} {da['f_break']['total_s']:>14.2f} {db['f_break']['total_s']:>14.2f} "
        f"{db['f_break']['total_s'] - da['f_break']['total_s']:>+14.2f}",
        f"{'WARN/ERROR':<18} {da['warns']+da['errors']:>14d} {db['warns']+db['errors']:>14d} "
        f"{(db['warns']+db['errors']) - (da['warns']+da['errors']):>+14d}",
    ])

    names_a = {s['name']: s for s in a['stats'].values()}
    names_b = {s['name']: s for s in b['stats'].values()}
    all_names = list(dict.fromkeys([*names_a, *names_b]))
    if all_names:
        lines.append('\n各角色上场分布(总秒数 / 上场次数):')
        for cname in all_names:
            sa = names_a.get(cname) or {'field': 0.0, 'entries': 0}
            sb = names_b.get(cname) or {'field': 0.0, 'entries': 0}
            va = f"{sa['field']:.1f}s/{sa['entries']}次"
            vb = f"{sb['field']:.1f}s/{sb['entries']}次"
            lines.append(f"  {cname:<14} A={va:<14} B={vb:<14} (净时长 {sb['field'] - sa['field']:+.1f}s)")
    return lines
