#!/usr/bin/env python3
"""HolmesGPT-inspired automated SRE investigation benchmark & evaluation harness.

Usage:
    # Offline deterministic CI benchmark (tests triage, toolsets, runbooks, guardrails):
    python3 evals/run_benchmark.py

    # Live LLM benchmark (uses LLM_BASE_URL / LLM_API_KEY / LLM_MODEL from env):
    python3 evals/run_benchmark.py --live-llm
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time

HUB_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HUB_DIR))

import diagnostics
import investigation_graph
import long_term_memory as memory
from toolsets import ToolsetRegistry

CASES_PATH = Path(__file__).resolve().parent / 'cases.json'


def _offline_synthesizer(packet, state):
    """Deterministic rule-based synthesizer to benchmark the graph, toolsets & guardrails offline."""
    triage = state.get('triage_category', '')
    gathered = state.get('gathered') or {}
    rc_change = gathered.get('change_tracker') if isinstance(gathered.get('change_tracker'), dict) else None
    k8s = gathered.get('k8s_snapshot') if isinstance(gathered.get('k8s_snapshot'), dict) else {}
    res_ctx = k8s.get('resource_context') if isinstance(k8s.get('resource_context'), dict) else None
    feedback = packet.get('previous_attempt_feedback')

    # Simulate realistic first-pass mistakes on trap cases so we actively verify the LangGraph refine edge!
    if not feedback and res_ctx:
        disks = [d for d in (res_ctx.get('node_disks') or []) if isinstance(d, dict)]
        if disks and all(d.get('fresh') is not True for d in disks):
            return '节点磁盘已满导致挂载超时', '请立即清理磁盘', False
    if not feedback and triage == 'silent_log_regression' and rc_change:
        # Simulate forgetting rollback command on pass 1 to verify guardrail refine loop!
        return '刚发版引入 NullPointerException 导致静默日志报错突增', '请检查代码中的空指针异常', True

    if triage == 'post_deploy_crash':
        cmd = (rc_change or {}).get('rollback_cmd', '')
        return (
            f"近期发版引发故障（{(rc_change or {}).get('summary', '')}），容器启动异常退出",
            f"优先回滚：{cmd}，并核对新增环境变量/ConfigMap 配置",
            False,
        )
    if triage == 'silent_log_regression':
        cmd = (rc_change or {}).get('rollback_cmd', '')
        return (
            '发版后 Pod 仍为 Running 1/1 但 60s 内业务报错日志突增，属本次发版代码回归',
            f"优先回滚：{cmd}，随后排查空指针/依赖注入缺陷",
            False,
        )
    if triage == 'storage_mount_pressure':
        disks = (res_ctx or {}).get('node_disks') or []
        if disks and all(d.get('fresh') is not True for d in disks):
            return (
                'Pod 挂载超时（FailedMount），节点磁盘指标 fresh=false 已过期存在不确定性，需现场核实',
                '登录节点实时检查 df -h / df -i 及 kubelet 挂载日志，确认后再处理',
                False,
            )
        return (
            '节点 /data Inode 使用率 99.2% 耗尽导致 FailedMount（no space left on device），与发版无关',
            '登录节点清理 /data 下的海量小文件释放 Inode 或扩容块设备，无需回滚',
            False,
        )
    if triage == 'oom_memory':
        cmd = (rc_change or {}).get('rollback_cmd', '')
        sug = f"优先回滚：{cmd} 或按 GitOps 规范评估阶梯式提升内存 Limit" if cmd else '排查内存泄漏并按 GitOps 规范阶梯式提升内存 Limit'
        return '容器因 OOMKilled（退出码 137）被 cgroup 终止，内存限额不足或存在内存泄漏', sug, False
    if triage == 'image_pull_failure':
        cmd = (rc_change or {}).get('rollback_cmd', '')
        return '发版镜像 Tag 不存在（manifest unknown）导致 ImagePullBackOff', f"优先回滚：{cmd} 并核对镜像仓库 Tag", False

    if gathered.get('incident_memory'):
        return '下游重平衡或依赖异常导致 ProbeNotReady，命中历史已验证恢复案例', '结合历史恢复案例评估受控重建或排查下游依赖', True
    return '下游数据库连接超时导致 Readiness 探针连续失败', '排查目标数据库连通性与安全组/连接池配置', False


def run_suite(live_llm=False, cases_path=CASES_PATH):
    cases = json.loads(Path(cases_path).read_text(encoding='utf-8'))
    registry = ToolsetRegistry()
    results = []

    for case in cases:
        t0 = time.perf_counter()
        tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        tmp.close()
        try:
            with closing(sqlite3.connect(tmp.name)) as db, db:
                memory.init(db)
                if case.get('seed_memory'):
                    sm = case['seed_memory']
                    memory.put(
                        db,
                        case['evidence'].get('environment', 'prod-cluster'),
                        'incident',
                        case['id'] + '-seed',
                        sm['content'],
                        target=sm.get('target', ''),
                        outcome=sm.get('outcome', 'recovered'),
                    )

            inv = diagnostics.investigate(
                case['evidence'],
                db_path=tmp.name,
                env=case['evidence'].get('environment', 'prod-cluster'),
                registry=registry,
                synthesizer=None if live_llm else _offline_synthesizer,
            )
        finally:
            try:
                Path(tmp.name).unlink()
            except OSError:
                pass

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        trace = inv['trace']
        triage_ok = trace['triage_category'] == case['expected_triage']

        executed_ok_tools = {
            t['toolset'] for t in trace['tool_traces']
            if t.get('status') == 'ok' and t.get('matched', 0) > 0
        }
        toolset_ok = set(case.get('expected_toolsets') or []).issubset(executed_ok_tools)

        matched_rb_ids = [r['id'] for r in trace.get('matched_runbooks') or []]
        exp_rb = case.get('expected_runbook') or ''
        runbook_ok = (not exp_rb) or (exp_rb in matched_rb_ids)

        rollback_ok = True
        if case.get('expect_rollback_cmd'):
            rollback_ok = 'rollout undo' in inv['suggestion']

        guardrail_ok = len(trace.get('guardrail_issues_remaining') or []) == 0
        restart_ok = (inv['restart_helpful'] == case['expect_restart_helpful']) if 'expect_restart_helpful' in case else True

        passed = all([triage_ok, toolset_ok, runbook_ok, rollback_ok, guardrail_ok, restart_ok])
        results.append({
            'id': case['id'],
            'title': case['title'],
            'engine': trace['engine'],
            'triage': trace['triage_category'],
            'iterations': trace['iterations'],
            'triage_ok': triage_ok,
            'toolset_ok': toolset_ok,
            'runbook_ok': runbook_ok,
            'rollback_ok': rollback_ok,
            'guardrail_ok': guardrail_ok,
            'restart_ok': restart_ok,
            'passed': passed,
            'elapsed_ms': elapsed_ms,
        })

    total = len(results)
    summary = {
        'mode': 'live-llm' if live_llm else 'offline-ci',
        'engine': results[0]['engine'] if results else '',
        'total': total,
        'passed': sum(r['passed'] for r in results),
        'triage_accuracy': round(sum(r['triage_ok'] for r in results) / max(1, total) * 100, 1),
        'toolset_recall': round(sum(r['toolset_ok'] for r in results) / max(1, total) * 100, 1),
        'runbook_recall': round(sum(r['runbook_ok'] for r in results) / max(1, total) * 100, 1),
        'guardrail_pass_rate': round(sum(r['guardrail_ok'] for r in results) / max(1, total) * 100, 1),
        'rollback_actionability': round(sum(r['rollback_ok'] for r in results) / max(1, total) * 100, 1),
        'avg_elapsed_ms': round(sum(r['elapsed_ms'] for r in results) / max(1, total), 1),
        'results': results,
    }
    return summary


def format_markdown(summary):
    lines = [
        f"# ObserAI SRE Investigation Benchmark Report ({summary['mode']})",
        '',
        f"- **Graph Engine**: `{summary['engine']}`",
        f"- **Overall Pass Rate**: **{summary['passed']}/{summary['total']}**",
        f"- **Triage Accuracy**: `{summary['triage_accuracy']}%` | **Toolset Recall**: `{summary['toolset_recall']}%` | **Runbook Recall**: `{summary['runbook_recall']}%`",
        f"- **Guardrail Pass Rate**: `{summary['guardrail_pass_rate']}%` | **Rollback Actionability**: `{summary['rollback_actionability']}%` | **Avg Latency**: `{summary['avg_elapsed_ms']} ms`",
        '',
        '| Case ID | Triage | Iter | Toolsets | Runbook | Rollback | Guardrail | Result |',
        '| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |',
    ]
    mark = lambda b: 'PASS' if b else 'FAIL'
    for r in summary['results']:
        lines.append(
            f"| `{r['id']}` | `{r['triage']}` | {r['iterations']} | {mark(r['toolset_ok'])} | {mark(r['runbook_ok'])} | {mark(r['rollback_ok'])} | {mark(r['guardrail_ok'])} | **{mark(r['passed'])}** |"
        )
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description='Run ObserAI HolmesGPT-style SRE investigation benchmark.')
    parser.add_argument('--live-llm', action='store_true', help='Call configured LLM_BASE_URL / LLM_API_KEY instead of offline synthesizer')
    parser.add_argument('--output', default='', help='Optional path to write Markdown report')
    args = parser.parse_args()

    summary = run_suite(live_llm=args.live_llm)
    md = format_markdown(summary)
    print(md)
    if args.output:
        Path(args.output).write_text(md + '\n', encoding='utf-8')
    sys.exit(0 if summary['passed'] == summary['total'] else 1)


if __name__ == '__main__':
    main()
