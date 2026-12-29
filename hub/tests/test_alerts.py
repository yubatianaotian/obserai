import datetime, json, sqlite3, sys, tempfile, time, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import alerts, notifications


def _iso_utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class AlertEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix='.db')
        self.c = sqlite3.connect(self.tmp.name)
        self.c.row_factory = sqlite3.Row
        notifications.init(self.c)
        alerts.init(self.c)
        self.hook = 'https://open.feishu.cn/open-apis/bot/v2/hook/test-hook-123456'

    def tearDown(self):
        self.c.close()
        self.tmp.close()

    def test_default_rules_seeded(self):
        rules = alerts.list_rules(self.c)
        self.assertGreaterEqual(len(rules), 7)
        types = {r['metric_type'] for r in rules}
        self.assertTrue({'pod_not_ready', 'pod_restarts', 'pvc_usage', 'warning_event', 'agent_offline', 'oom_memory'} <= types)
        warn_rule = next(r for r in rules if r['id'] == 'rule-warning-events')
        self.assertIn('10分钟', warn_rule['name'])

    def test_pod_restarts_warning_events_and_feishu_outbox(self):
        now = 1700000000.0
        payload = {
            'pods': [
                {'namespace': 'application', 'name': 'web-1', 'uid': 'uid-web-1', 'phase': 'Running', 'ready': True, 'restarts': 5, 'opt_in': True},
                {'namespace': 'application', 'name': 'healthy-1', 'uid': 'uid-healthy-1', 'phase': 'Running', 'ready': True, 'restarts': 0, 'opt_in': True},
            ],
            'volumes': [
                {'namespace': 'infrastructure', 'name': 'pg-data', 'percent': 88.5, 'storageClass': 'gp3', 'expandable': False},
            ],
            'warning_events': [
                {'namespace': 'application', 'reason': 'FailedToRetrieveImagePullSecret', 'object': 'web-1', 'message': 'secret missing', 'last_seen': _iso_utc(now - 30)},
                {'namespace': 'application', 'reason': 'FailedToRetrieveImagePullSecret', 'object': 'web-2', 'message': 'secret missing', 'last_seen': _iso_utc(now - 10)},
            ],
            'incidents': [],
        }
        # At t=0: historical restarts=5 sets baseline (does NOT fire); pvc_critical (0s) and warning_event (0s) fire immediately; pvc_high (60s) is pending
        alerts.evaluate_environment(self.c, 'prod-cluster', 'Prod Cluster', 'active', now, payload, self.hook, now=now)
        self.assertEqual(len(alerts.list_alerts(self.c, env='prod-cluster', status='active')), 2)
        self.assertEqual(len(notifications.list_outbox(self.c)), 2)

        # At t+65s: web-1 gains +2 new restarts -> pod_restarts fires; pvc_high finishes duration_seconds=60 and fires (total 4)
        payload2 = json.loads(json.dumps(payload))
        payload2['pods'][0]['restarts'] = 7
        alerts.evaluate_environment(self.c, 'prod-cluster', 'Prod Cluster', 'active', now + 65, payload2, self.hook, now=now + 65)
        self.assertEqual(len(alerts.list_alerts(self.c, env='prod-cluster', status='active')), 4)
        self.assertEqual(len(notifications.list_outbox(self.c)), 4)

        # Auto-resolve when cluster becomes healthy + sends recovery notification
        clean_payload = {'pods': [], 'volumes': [], 'warning_events': [], 'incidents': []}
        alerts.evaluate_environment(self.c, 'prod-cluster', 'Prod Cluster', 'active', now + 90, clean_payload, self.hook, now=now + 90)
        self.assertEqual(len(alerts.list_alerts(self.c, env='prod-cluster', status='active')), 0)
        self.assertEqual(len(alerts.list_alerts(self.c, env='prod-cluster', status='resolved')), 4)
        self.assertEqual(len(notifications.list_outbox(self.c)), 8)

    def test_warning_event_10m_window_and_auto_resolve(self):
        now = 1796307382.0  # 2026-12-03 22:16:22 UTC+8
        stale_ts = now - 605  # > 10 minutes ago
        fresh_ts = now - 120  # 2 minutes ago

        # Stale event alone must NOT trigger alert
        stale_payload = {
            'pods': [], 'volumes': [], 'incidents': [],
            'warning_events': [
                {'namespace': 'infrastructure', 'reason': 'Unhealthy', 'object': 'kafka-zookeeper-0', 'message': 'old probe fail', 'last_seen': _iso_utc(stale_ts)},
            ],
        }
        alerts.evaluate_environment(self.c, 'staging-cluster', 'staging-cluster（私有化生产）', 'active', now, stale_payload, self.hook, now=now)
        self.assertEqual(len(alerts.list_alerts(self.c, env='staging-cluster', status='active')), 0)
        self.assertEqual(len(notifications.list_outbox(self.c)), 0)

        # Mixed stale + fresh events: only fresh event is counted and included in summary/detail/Feishu message
        mixed_payload = {
            'pods': [], 'volumes': [], 'incidents': [],
            'warning_events': [
                {'namespace': 'infrastructure', 'reason': 'Unhealthy', 'object': 'kafka-zookeeper-1', 'message': 'old probe fail', 'last_seen': _iso_utc(stale_ts)},
                {'namespace': 'infrastructure', 'reason': 'Unhealthy', 'object': 'kafka-zookeeper-0', 'message': 'Liveness probe failed: timeout', 'last_seen': _iso_utc(fresh_ts)},
            ],
        }
        alerts.evaluate_environment(self.c, 'staging-cluster', 'staging-cluster（私有化生产）', 'active', now, mixed_payload, self.hook, now=now)
        active = alerts.list_alerts(self.c, env='staging-cluster', status='active')
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]['detail']['count'], 1)
        self.assertEqual(active[0]['detail']['objects'], ['kafka-zookeeper-0'])
        self.assertEqual(active[0]['detail']['window_seconds'], 600)
        self.assertEqual(active[0]['detail']['latest_event_time'], '2026-12-03 22:14:22 UTC+8')
        self.assertIn('2026-12-03 22:14:22 UTC+8', active[0]['summary'])

        row = self.c.execute('SELECT * FROM notification_outbox ORDER BY created DESC LIMIT 1').fetchone()
        msg = notifications.message(row, 'https://console.example.com')
        self.assertIn('事件时间：2026-12-03 22:14:22 UTC+8', msg['content']['text'])
        self.assertIn('近 10 分钟检测到 1 条 Unhealthy 事件', msg['content']['text'])

        # Once 10 minutes pass after fresh_ts without a newer event, same payload auto-resolves
        later = fresh_ts + 605
        alerts.evaluate_environment(self.c, 'staging-cluster', 'staging-cluster（私有化生产）', 'active', later, mixed_payload, self.hook, now=later)
        self.assertEqual(len(alerts.list_alerts(self.c, env='staging-cluster', status='active')), 0)
        resolved = alerts.list_alerts(self.c, env='staging-cluster', status='resolved')
        self.assertEqual(len(resolved), 1)
        self.assertEqual(len(notifications.list_outbox(self.c)), 2)

    def test_init_migrates_legacy_rule_names(self):
        self.c.execute("UPDATE alert_rules SET name='K8s 集群 Warning 异常事件' WHERE id='rule-warning-events'")
        self.c.execute("UPDATE alert_rules SET name='Pod 累计重启次数过高', threshold=3 WHERE id='rule-pod-restarts'")
        alerts.init(self.c)
        rules = {r['id']: r for r in alerts.list_rules(self.c)}
        self.assertEqual(rules['rule-warning-events']['name'], 'K8s 集群 Warning 异常事件（10分钟窗口）')
        self.assertEqual(rules['rule-pod-restarts']['name'], 'Pod 近期新增重启次数过高（15分钟窗口）')
        self.assertEqual(rules['rule-pod-restarts']['threshold'], 2.0)

    def test_silence_suppresses_notification_and_can_expire(self):
        sil = alerts.create_silence(self.c, {
            'name': 'mute-app',
            'env_scope': 'prod-cluster',
            'namespace_pattern': 'application',
            'resource_pattern': '*web-1*',
            'severity': '*',
            'duration_minutes': 60,
            'reason': 'maintenance',
        })
        now = time.time() + 1
        base_payload = {
            'pods': [{'namespace': 'application', 'name': 'web-1', 'uid': 'uid-web-1', 'phase': 'Running', 'ready': True, 'restarts': 2, 'opt_in': True}],
            'volumes': [], 'warning_events': [], 'incidents': [],
        }
        alerts.evaluate_environment(self.c, 'prod-cluster', 'Prod Cluster', 'active', now, base_payload, self.hook, now=now)
        inc_payload = {
            'pods': [{'namespace': 'application', 'name': 'web-1', 'uid': 'uid-web-1', 'phase': 'Running', 'ready': True, 'restarts': 4, 'opt_in': True}],
            'volumes': [], 'warning_events': [], 'incidents': [],
        }
        alerts.evaluate_environment(self.c, 'prod-cluster', 'Prod Cluster', 'active', now + 10, inc_payload, self.hook, now=now + 10)
        items = alerts.list_alerts(self.c, env='prod-cluster', status='active')
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['silenced'], 1)
        self.assertEqual(len(notifications.list_outbox(self.c)), 0)

        # Expire silence -> next evaluation notifies
        self.assertTrue(alerts.expire_silence(self.c, sil['id']))
        alerts.evaluate_environment(self.c, 'prod-cluster', 'Prod Cluster', 'active', now + 15, inc_payload, self.hook, now=now + 15)
        self.assertEqual(len(notifications.list_outbox(self.c)), 1)

    def test_agent_offline_and_ack(self):
        now = 1700000500.0
        alerts.evaluate_environment(self.c, 'staging-cluster', 'Staging Cluster', 'active', now - 300, {}, self.hook, now=now, only_offline=True)
        items = alerts.list_alerts(self.c, env='staging-cluster', status='active')
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['metric_type'], 'agent_offline')
        acked = alerts.ack_alert(self.c, items[0]['id'])
        self.assertEqual(acked['status'], 'acknowledged')

    def test_feishu_message_format_for_alerts(self):
        res = alerts.send_test_alert(self.c, 'prod-cluster', 'Prod Cluster', self.hook)
        self.assertTrue(res['enqueued'])
        row = self.c.execute('SELECT * FROM notification_outbox LIMIT 1').fetchone()
        msg = notifications.message(row, 'https://console.example.com')
        self.assertEqual(msg['msg_type'], 'text')
        self.assertIn('ObserAI 告警通道测试', msg['content']['text'])
        self.assertIn('/#alerts', msg['content']['text'])


if __name__ == '__main__':
    unittest.main()
