import json
import os
import sqlite3
import tempfile
import unittest

import diagnostics
import notifications


class TestChangeCorrelation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self.tmp.close()
        self.db_path = self.tmp.name
        with sqlite3.connect(self.db_path) as c:
            c.execute('CREATE TABLE audit(id TEXT PRIMARY KEY, env TEXT, ts REAL, payload TEXT)')
            diagnostics.init(c)
            notifications.init(c)
        os.environ['LLM_API_KEY'] = 'test-key'
        os.environ['LLM_BASE_URL'] = 'https://llm.local/v1'
        os.environ['LLM_MODEL'] = 'test-model'

    def tearDown(self):
        try:
            os.unlink(self.db_path)
        except OSError:
            pass

    def test_ingest_and_notify_with_recent_change(self):
        env = {'id': 'prod-a', 'name': '生产集群A'}
        payload = {
            'incidents': [{
                'kind': 'Pod',
                'namespace': 'application',
                'name': 'checkout-api-rev2-abc12',
                'phase': 'Running',
                'ready': False,
                'restarts': 3,
                'reason': 'CrashLoopBackOff',
                'diagnostics': {
                    'container': 'api',
                    'exit_code': 1,
                    'term_reason': 'Error',
                    'log_excerpt': 'FATAL: missing env DB_DSN in v1.3',
                    'recent_change': {
                        'kind': 'Deployment',
                        'namespace': 'application',
                        'workload': 'checkout-api',
                        'revision': '2',
                        'prev_revision': '1',
                        'minutes_ago': 12,
                        'image_diffs': [{'container': 'api', 'from': 'app/checkout:v1.2', 'to': 'app/checkout:v1.3'}],
                        'summary': '12 分钟前部署 Deployment/checkout-api (rev 1→2)；镜像变更: api(checkout: v1.2 → v1.3)',
                        'rollback_cmd': 'kubectl -n application rollout undo deployment/checkout-api --to-revision=1',
                    },
                },
            }],
            'warning_events': [],
        }
        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            n = diagnostics.ingest(c, env, payload)
            self.assertEqual(n, 1)
            row = c.execute('SELECT * FROM ai_diagnostics').fetchone()
            ev_in = json.loads(row['evidence'])
            self.assertIn('recent_change', ev_in)
            self.assertEqual(ev_in['recent_change']['minutes_ago'], 12)
            self.assertEqual(ev_in['recent_change']['rollback_cmd'], 'kubectl -n application rollout undo deployment/checkout-api --to-revision=1')

        captured = {}
        def fake_eval(evidence):
            captured['evidence'] = evidence
            return (
                '12 分钟前镜像从 v1.2 升到 v1.3 后缺失环境变量 DB_DSN 导致启动崩溃',
                '立即执行回滚: ' + evidence['recent_change']['rollback_cmd'],
                False,
            )

        did = diagnostics.process_one(self.db_path, 'https://open.feishu.cn/open-apis/bot/v2/hook/test123', 'https://console.local', evaluator=fake_eval)
        self.assertTrue(did)
        self.assertIn('recent_change', captured['evidence'])

        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            outbox = c.execute('SELECT * FROM notification_outbox').fetchone()
            self.assertIsNotNone(outbox)
            msg = notifications.message(outbox, 'https://console.local')
            txt = msg['content']['text']
            self.assertIn('🚀 关联变更：12 分钟前部署 Deployment/checkout-api', txt)
            self.assertIn('⏪ 建议回滚：kubectl -n application rollout undo deployment/checkout-api --to-revision=1', txt)

    def test_new_revision_bypasses_old_cooldown(self):
        env = {'id': 'prod-a', 'name': '生产集群A'}
        def make_payload(rev):
            return {
                'incidents': [{
                    'kind': 'Pod',
                    'namespace': 'application',
                    'name': 'checkout-api-654321ab-abc12',
                    'restarts': 3,
                    'reason': 'CrashLoopBackOff',
                    'diagnostics': {
                        'exit_code': 1,
                        'log_excerpt': f'boom in rev {rev}',
                        'recent_change': {'workload': 'checkout-api', 'revision': str(rev), 'minutes_ago': 2, 'summary': f'rev {rev}'},
                    },
                }],
                'warning_events': [],
            }
        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            self.assertEqual(diagnostics.ingest(c, env, make_payload(1)), 1)
            self.assertEqual(diagnostics.ingest(c, env, make_payload(2)), 1)



    def test_post_deploy_log_error_spike_running_pod(self):
        env = {'id': 'prod-a', 'name': '生产集群A'}
        payload = {
            'incidents': [{
                'kind': 'Pod',
                'namespace': 'application',
                'name': 'order-svc-rev2-xyz99',
                'phase': 'Running',
                'ready': True,
                'restarts': 0,
                'reason': 'PostDeployLogErrorSpike',
                'diagnostics': {
                    'container': 'app',
                    'log_source': 'log-spike-60s',
                    'log_excerpt': 'ERROR NullPointerException: couponService is null',
                    'error_spike': {
                        'window_seconds': 60,
                        'error_count': 18,
                        'baseline_count': 0,
                        'ratio': 18.0,
                        'top_signatures': ['[x18] ERROR NullPointerException: couponService is null'],
                        'summary': '60s 内突增 18 条报错日志（发版前基线 0 条）',
                    },
                    'recent_change': {
                        'workload': 'order-svc',
                        'revision': '2',
                        'prev_revision': '1',
                        'minutes_ago': 3,
                        'summary': '3 分钟前部署 Deployment/order-svc (rev 1→2)',
                        'rollback_cmd': 'kubectl -n application rollout undo deployment/order-svc --to-revision=1',
                    },
                },
            }],
            'warning_events': [],
        }
        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            self.assertEqual(diagnostics.ingest(c, env, payload), 1)
        did = diagnostics.process_one(
            self.db_path,
            'https://open.feishu.cn/open-apis/bot/v2/hook/test123',
            'https://console.local',
            evaluator=lambda ev: ('v2.1 发版引入空指针异常导致报错突增', '执行回滚: ' + ev['recent_change']['rollback_cmd'], False),
        )
        self.assertTrue(did)
        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            outbox = c.execute('SELECT * FROM notification_outbox').fetchone()
            txt = notifications.message(outbox, 'https://console.local')['content']['text']
            self.assertIn('📈 日志突增：60s 内突增 18 条报错日志', txt)
            self.assertIn('⏪ 建议回滚：kubectl -n application rollout undo deployment/order-svc --to-revision=1', txt)

    def test_transient_probe_not_ready_with_startup_logs_waits_for_grace(self):
        env = {'id': 'aliyun-prod', 'name': 'aliyun-prod'}
        payload = {
            'incidents': [{
                'kind': 'Pod',
                'namespace': 'application',
                'name': 'app-analysis-rpc-858b95b887-nhg6v',
                'uid': 'pod-uid-restart-1',
                'phase': 'Running',
                'ready': False,
                'restarts': 0,
                'reason': 'ProbeNotReady',
                'diagnostics': {
                    'container': 'daprd',
                    'log_source': 'current',
                    'log_excerpt': 'level=info msg="http server is running on port 3500" app_id=app-analysis-rpc',
                    'recent_change': {
                        'workload': 'app-analysis-rpc',
                        'revision': '16',
                        'prev_revision': '15',
                        'minutes_ago': 0,
                        'summary': '刚刚(<1分钟前)部署 Deployment/app-analysis-rpc (rev 15→16)',
                        'rollback_cmd': 'kubectl -n application rollout undo deployment/app-analysis-rpc --to-revision=15',
                    },
                },
            }],
            'warning_events': [],
        }
        t0 = 1800000000.0
        with sqlite3.connect(self.db_path) as c:
            c.row_factory = sqlite3.Row
            # First seen during restart/rollout: must NOT enqueue even though startup logs exist.
            self.assertEqual(diagnostics.ingest(c, env, payload, now=t0), 0)
            # Still starting up at +45s (< 90s grace): must NOT enqueue.
            self.assertEqual(diagnostics.ingest(c, env, payload, now=t0 + 45), 0)
            # Pod becomes Ready at +60s -> clears observation window.
            self.assertEqual(diagnostics.ingest(c, env, {'incidents': [], 'warning_events': []}, now=t0 + 60), 0)
            # Restarts again at +100s -> starts a fresh grace timer (must NOT enqueue immediately).
            self.assertEqual(diagnostics.ingest(c, env, payload, now=t0 + 100), 0)
            self.assertEqual(diagnostics.ingest(c, env, payload, now=t0 + 170), 0)
            # Continuously stuck in ProbeNotReady for 95s (>= 90s grace) -> NOW enqueues!
            self.assertEqual(diagnostics.ingest(c, env, payload, now=t0 + 195), 1)
            row = c.execute('SELECT evidence FROM ai_diagnostics').fetchone()
            ev = json.loads(row['evidence'])
            self.assertEqual(ev['observed_not_ready_seconds'], 95)


if __name__ == '__main__':
    unittest.main()
