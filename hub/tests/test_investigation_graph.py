from contextlib import closing
import json
import sqlite3
import tempfile
import unittest

import diagnostics
import investigation_graph
import long_term_memory as memory
import notifications
from toolsets import ToolsetRegistry


class InvestigationGraphAndToolsetTests(unittest.TestCase):
    def test_yaml_toolsets_load_toggle_and_budget_truncation(self):
        reg = ToolsetRegistry(overrides={
            'incident_memory': {'enabled': False},
            'log_analyzer': {'enabled': True, 'output_budget_chars': 200},
        })
        self.assertTrue(reg.is_enabled('k8s_snapshot'))
        self.assertFalse(reg.is_enabled('incident_memory'))

        data, trace = reg.execute('incident_memory', {'workload': 'api'})
        self.assertIsNone(data)
        self.assertEqual(trace['status'], 'disabled')

        big_ev = {'log_source': 'previous', 'log_excerpt': 'ERROR boom line ' * 100}
        log_data, log_trace = reg.execute('log_analyzer', big_ev)
        self.assertTrue(log_trace['truncated'])
        self.assertLessEqual(log_trace['chars'], 260)
        self.assertTrue(log_data.get('_truncated'))

    def test_runbook_catalog_matches_expected_sop(self):
        reg = ToolsetRegistry()
        rbs, trace = reg.execute(
            'runbook_catalog',
            {
                'reason': 'ContainerCreating',
                'warning_events': [{'reason': 'FailedMount', 'message': 'no space left on device'}],
                'resource_context': {'node': {'disk_pressure': True}, 'node_disks': [{'inode_percent': 99.1, 'fresh': True}]},
            },
            triage_category='storage_mount_pressure',
        )
        self.assertEqual(trace['status'], 'ok')
        self.assertGreaterEqual(len(rbs), 1)
        self.assertEqual(rbs[0]['id'], 'rb-storage-mount-inode')

    def test_langgraph_guardrail_refine_loop_fixes_missing_rollback_and_stale_trap(self):
        calls = []

        def flaky_synth(packet, state):
            calls.append(packet)
            if len(calls) == 1:
                # Pass 1 omits rollback_cmd AND falsely marks restart_helpful=True
                return ('发版引入 NPE 回归故障', '请检查代码空指针', True)
            # Pass 2 receives previous_attempt_feedback and corrects both!
            self.assertIn('previous_attempt_feedback', packet)
            return (
                '发版引入 NPE 回归故障',
                '优先回滚：kubectl -n application rollout undo deployment/order-svc --to-revision=1',
                False,
            )

        ev = {
            'environment': 'prod-cluster',
            'namespace': 'application',
            'workload': 'order-svc',
            'reason': 'PostDeployLogErrorSpike',
            'error_spike': {'error_count': 12, 'summary': '60s 突增 12 条'},
            'recent_change': {
                'workload': 'order-svc',
                'minutes_ago': 4,
                'rollback_cmd': 'kubectl -n application rollout undo deployment/order-svc --to-revision=1',
            },
        }
        res = diagnostics.investigate(ev, synthesizer=flaky_synth)
        self.assertEqual(len(calls), 2)
        self.assertEqual(res['trace']['iterations'], 2)
        self.assertEqual(res['trace']['triage_category'], 'silent_log_regression')
        self.assertIn('rollout undo', res['suggestion'])
        self.assertFalse(res['restart_helpful'])
        self.assertEqual(res['trace']['guardrail_issues_remaining'], [])

    def test_benchmark_suite_passes_100_percent_offline(self):
        from evals.run_benchmark import run_suite

        summary = run_suite(live_llm=False)
        self.assertEqual(summary['total'], 10)
        self.assertEqual(summary['passed'], 10)
        self.assertEqual(summary['triage_accuracy'], 100.0)
        self.assertEqual(summary['toolset_recall'], 100.0)
        self.assertEqual(summary['runbook_recall'], 100.0)
        self.assertEqual(summary['guardrail_pass_rate'], 100.0)

    def test_feishu_notification_renders_matched_runbook(self):
        row = {
            'id': 'diag/1',
            'created': 1700000000.0,
            'payload': json.dumps({
                'environment': 'prod',
                'name': 'Prod',
                'event': {
                    'ts': 1700000000.0,
                    'action': 'ai-diagnose',
                    'target': 'Pod/application/checkout-1',
                    'before': {'reason': 'CrashLoopBackOff', 'restarts': 3, 'exit_code': 1},
                    'after': {
                        'root_cause': '发版缺环境变量',
                        'suggestion': '执行回滚',
                        'rollback_cmd': 'kubectl -n application rollout undo deployment/checkout --to-revision=1',
                        'restart_helpful': False,
                        'investigation_trace': {
                            'matched_runbooks': [{'id': 'rb-post-deploy-crash', 'title': '发版后 Pod 崩溃标准处置 SOP'}],
                        },
                    },
                },
            }, ensure_ascii=False),
        }
        txt = notifications.message(row, 'https://console.example.com')['content']['text']
        self.assertIn('📚 命中 SOP：发版后 Pod 崩溃标准处置 SOP', txt)


if __name__ == '__main__':
    unittest.main()
