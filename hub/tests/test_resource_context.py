from contextlib import closing
import json
import os
import sqlite3
import unittest
from unittest.mock import patch

import diagnostics


class ResourceContextTests(unittest.TestCase):
    def setUp(self):
        self.inc = {'kind': 'Pod', 'namespace': 'shop', 'name': 'web', 'uid': 'pod1',
                    'reason': 'ContainerCreating',
                    'resources': {'node_name': 'worker', 'pvc_claims': ['data', 'data', 'new']}}
        self.payload = {
            'incidents': [self.inc],
            'nodes': [{'name': 'other'}, {'name': 'worker', 'disk_pressure': True}],
            'node_disks': [{'node': 'worker', 'mountpoint': '/', 'inode_percent': 99, 'fresh': True},
                           {'node': 'other', 'percent': 100}],
            'pvc_inventory': [{'namespace': 'shop', 'name': 'data', 'uid': 'v1', 'phase': 'Bound'},
                              {'namespace': 'shop', 'name': 'new', 'uid': 'v3'}],
            'volumes': [{'namespace': 'shop', 'name': 'data', 'uid': 'v1', 'percent': 88, 'fresh': False},
                        {'namespace': 'dev', 'name': 'data', 'uid': 'v2', 'percent': 100},
                        {'namespace': 'shop', 'name': 'new', 'uid': 'deleted', 'percent': 99}],
        }

    @patch.dict(os.environ, {'LLM_BASE_URL': 'https://example.invalid', 'LLM_API_KEY': 'fake'})
    def test_mount_failure_without_logs_uses_same_report(self):
        event = {'namespace': 'shop', 'object': 'web', 'object_kind': 'Pod', 'object_uid': 'old',
                 'reason': 'FailedMount'}
        self.payload['warning_events'] = [event]
        with closing(sqlite3.connect(':memory:')) as db:
            db.row_factory = sqlite3.Row
            diagnostics.init(db)
            env = {'id': 'prod', 'name': 'Production'}
            self.assertEqual(diagnostics.ingest(db, env, self.payload), 0)
            self.payload['warning_events'].append(dict(event, object_uid='pod1'))
            self.assertEqual(diagnostics.ingest(db, env, self.payload), 1)
            evidence = json.loads(db.execute('SELECT evidence FROM ai_diagnostics').fetchone()[0])
        self.assertEqual(len(evidence['warning_events']), 1)
        ctx = evidence['resource_context']
        self.assertTrue(ctx['node']['disk_pressure'])
        self.assertEqual([d['inode_percent'] for d in ctx['node_disks']], [99])
        data, new = ctx['pvcs']
        self.assertEqual(data['inventory']['phase'], 'Bound')
        self.assertEqual(data['usage'], {'percent': 88, 'fresh': False})
        self.assertIsNone(new['usage'])

    def test_old_agent_and_unscheduled_pod(self):
        self.assertIsNone(diagnostics._resource_context({}, {}))
        self.inc['resources']['node_name'] = ''
        ctx = diagnostics._resource_context(self.inc, {})
        self.assertIsNone(ctx['node'])
        self.assertEqual(ctx['node_disks'], [])
        self.assertIsNone(ctx['pvcs'][0]['usage'])

    def test_bounded_context_prioritizes_fresh_inode_pressure(self):
        self.payload['node_disks'] += [{'node': 'worker', 'percent': 90, 'fresh': True}] * 10
        self.inc['resources']['pvc_claims'] = [str(i) for i in range(15)]
        ctx = diagnostics._resource_context(self.inc, self.payload)
        self.assertEqual(ctx['node_disks'][0]['inode_percent'], 99)
        self.assertEqual(ctx['disks_omitted'], 3)
        self.assertEqual(ctx['pvcs_omitted'], 3)
