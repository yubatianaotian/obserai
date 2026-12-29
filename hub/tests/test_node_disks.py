import sqlite3, sys, tempfile, unittest, urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import agent, alerts, installer, notifications
from common import DEFAULT_POLICY


class NodeDiskAndCollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db")
        self.c = sqlite3.connect(self.tmp.name)
        self.c.row_factory = sqlite3.Row
        notifications.init(self.c)
        alerts.init(self.c)
        self.hook = "https://open.feishu.cn/open-apis/bot/v2/hook/test-hook-node-123"

    def tearDown(self):
        self.c.close()
        self.tmp.close()

    def test_nanosecond_event_timestamp_parse_fix(self):
        ts = alerts._parse_event_ts("2026-12-28T08:00:00.123456789Z")
        self.assertIsNotNone(ts)
        self.assertAlmostEqual(ts, 1798444800.123456, places=4)

    def test_node_disk_usage_alert_and_auto_resolve(self):
        now = 1700000000.0
        payload = {
            "node_disks": [
                {
                    "node": "worker-01",
                    "mountpoint": "/data",
                    "is_data_disk": True,
                    "used": 88 * (1024 ** 3),
                    "avail": 12 * (1024 ** 3),
                    "capacity": 100 * (1024 ** 3),
                    "percent": 88.0,
                    "inode_percent": 25.0,
                    "fresh": True,
                },
                {
                    "node": "worker-01",
                    "mountpoint": "/",
                    "is_data_disk": False,
                    "used": 30 * (1024 ** 3),
                    "avail": 70 * (1024 ** 3),
                    "capacity": 100 * (1024 ** 3),
                    "percent": 30.0,
                    "inode_percent": 10.0,
                    "fresh": True,
                },
            ],
            "nodes": [
                {"name": "worker-01", "ip": "10.0.0.1", "ready": True, "disk_pressure": True, "memory_pressure": False, "pid_pressure": False},
            ],
            "errors": [
                {"source": "prometheus-pvc", "error": "Name does not resolve"},
            ],
        }
        alerts.evaluate_environment(self.c, "edge-cluster", "edge-cluster", "active", now, payload, self.hook, now=now)
        active = [dict(r) for r in self.c.execute("SELECT rule_id, status, resource, title FROM alerts").fetchall()]
        by_rule = {r["rule_id"]: r for r in active}
        # 88% fires critical immediately (duration=0) and puts warning in pending (duration=60)
        self.assertEqual(by_rule["rule-node-disk-critical"]["status"], "firing")
        self.assertIn("数据盘", by_rule["rule-node-disk-critical"]["title"])
        self.assertEqual(by_rule["rule-node-disk-high"]["status"], "pending")
        self.assertEqual(by_rule["rule-node-unhealthy"]["status"], "pending")
        self.assertEqual(by_rule["rule-collector-error"]["status"], "pending")

        # After 130s, pending alerts promote to firing
        alerts.evaluate_environment(self.c, "edge-cluster", "edge-cluster", "active", now + 130, payload, self.hook, now=now + 130)
        by_rule = {r["rule_id"]: r["status"] for r in self.c.execute("SELECT rule_id, status FROM alerts").fetchall()}
        self.assertEqual(by_rule["rule-node-disk-high"], "firing")
        self.assertEqual(by_rule["rule-node-unhealthy"], "firing")
        self.assertEqual(by_rule["rule-collector-error"], "firing")

        # Disk cleaned & errors resolved -> auto resolve
        clean_payload = {
            "node_disks": [{**payload["node_disks"][0], "percent": 40.0, "used": 40 * (1024 ** 3), "avail": 60 * (1024 ** 3)}],
            "nodes": [{"name": "worker-01", "ip": "10.0.0.1", "ready": True, "disk_pressure": False, "memory_pressure": False, "pid_pressure": False}],
            "errors": [],
        }
        alerts.evaluate_environment(self.c, "edge-cluster", "edge-cluster", "active", now + 200, clean_payload, self.hook, now=now + 200)
        statuses = {r["status"] for r in self.c.execute("SELECT status FROM alerts").fetchall()}
        self.assertEqual(statuses, {"resolved"})

    def test_agent_node_disk_metrics_maps_ip_to_node_name(self):
        ctrl = object.__new__(agent.Controller)
        def fake_req(url, *args, **kwargs):
            url = urllib.parse.unquote(url)
            if "node_filesystem_avail_bytes" in url and "timestamp" not in url:
                return {"status": "success", "data": {"result": [
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/data", "device": "/dev/vdb1", "fstype": "ext4"}, "value": [1700000000, str(15 * 1024**3)]},
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/", "device": "/dev/vda1", "fstype": "ext4"}, "value": [1700000000, str(70 * 1024**3)]},
                ]}}
            if "node_filesystem_size_bytes" in url:
                return {"status": "success", "data": {"result": [
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/data", "device": "/dev/vdb1", "fstype": "ext4"}, "value": [1700000000, str(100 * 1024**3)]},
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/", "device": "/dev/vda1", "fstype": "ext4"}, "value": [1700000000, str(100 * 1024**3)]},
                ]}}
            if "timestamp(" in url:
                return {"status": "success", "data": {"result": [
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/data"}, "value": [1700000000, "12"]},
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/"}, "value": [1700000000, "12"]},
                ]}}
            if "node_filesystem_files_free" in url:
                return {"status": "success", "data": {"result": [
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/data"}, "value": [1700000000, "1000"]},
                ]}}
            if "node_filesystem_files{" in url:
                return {"status": "success", "data": {"result": [
                    {"metric": {"instance": "10.0.0.5:9100", "mountpoint": "/data"}, "value": [1700000000, "10000"]},
                ]}}
            return {"status": "success", "data": {"result": []}}
        ctrl.request = fake_req
        disks = ctrl.node_disk_metrics({"10.0.0.5": "k8s-worker-05"})
        self.assertEqual(len(disks), 2)
        self.assertEqual(disks[0]["node"], "k8s-worker-05")
        self.assertEqual(disks[0]["mountpoint"], "/data")
        self.assertTrue(disks[0]["is_data_disk"])
        self.assertEqual(disks[0]["percent"], 85.0)
        self.assertEqual(disks[0]["inode_percent"], 90.0)
        self.assertFalse(disks[1]["is_data_disk"])

    def test_installer_includes_readonly_nodes_rbac(self):
        env = {"id": "demo", "policy": DEFAULT_POLICY, "config": {"observe_namespaces": ["application"], "auto_namespaces": [], "allow_pvc_expand": False}}
        items = installer.render(env, {"token": "t", "cert": "c", "key": "k", "ca": "a"}, Path(__file__).resolve().parent.parent, "https://console.example.com")["items"]
        cr = next(i for i in items if i["kind"] == "ClusterRole")
        node_rules = [r for r in cr["rules"] if "nodes" in r["resources"]]
        self.assertEqual(len(node_rules), 1)
        self.assertEqual(set(node_rules[0]["verbs"]), {"get", "list", "watch"})

    def test_local_path_pvc_alert_is_skipped(self):
        now = 1700000000.0
        payload = {
            "volumes": [
                {"namespace": "infrastructure", "name": "minio-0", "percent": 92.0, "storageClass": "local-path", "expandable": False},
                {"namespace": "infrastructure", "name": "rds-ebs", "percent": 88.0, "storageClass": "gp3", "expandable": True},
            ],
        }
        alerts.evaluate_environment(self.c, "media-cluster", "media-cluster", "active", now, payload, self.hook, now=now)
        res_list = [r[0] for r in self.c.execute("SELECT resource FROM alerts WHERE metric_type='pvc_usage'").fetchall()]
        self.assertNotIn("PVC/infrastructure/minio-0", res_list)
        self.assertIn("PVC/infrastructure/rds-ebs", res_list)

    def test_kubelet_summary_fallback_collects_root_and_data_disk(self):
        ctrl = object.__new__(agent.Controller)
        ctrl.ceiling = {"observe_namespaces": ["infrastructure"]}
        ctrl.kube = lambda path: {
            "node": {"fs": {"capacityBytes": 40 * 1024**3, "availableBytes": 7 * 1024**3, "inodes": 1000, "inodesFree": 800}},
            "pods": [{"volume": [{"pvcRef": {"namespace": "infrastructure", "name": "data-emqx-0"}, "capacityBytes": 400 * 1024**3, "availableBytes": 150 * 1024**3, "inodes": 10000, "inodesFree": 9900}]}],
        }
        pvc_m, disks = ctrl.kubelet_summary_metrics([{"name": "worker-k3s-01", "ip": "10.0.1.10"}])
        self.assertIn(("infrastructure", "data-emqx-0"), pvc_m)
        self.assertEqual(len(disks), 2)
        self.assertEqual(disks[0]["mountpoint"], "/")
        self.assertEqual(disks[0]["percent"], 82.5)
        self.assertEqual(disks[1]["mountpoint"], "/data")
        self.assertTrue(disks[1]["is_data_disk"])


if __name__ == "__main__":
    unittest.main()
