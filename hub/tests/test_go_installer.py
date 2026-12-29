import unittest
from pathlib import Path

import installer


class GoInstallerTests(unittest.TestCase):
    def test_default_new_cluster_uses_go_agent_and_watch_rbac(self):
        env = {
            'id': 'new-cluster',
            'policy': {'enabled': True, 'namespaces': ['application']},
            'config': {
                'observe_namespaces': ['application'],
                'auto_namespaces': ['application'],
            },
        }
        items = installer.render(
            env,
            {'token': 'tok', 'cert': 'crt', 'key': 'key', 'ca': 'ca'},
            Path(__file__).resolve().parent.parent,
            'https://console.example.com',
        )['items']

        by_kind = {(x['kind'], x['metadata']['name']): x for x in items}
        deploy = by_kind[('Deployment', 'obserai-agent')]
        container = deploy['spec']['template']['spec']['containers'][0]
        self.assertIn('obserai-agent-go', container['image'])
        self.assertEqual(container['command'], ['/usr/local/bin/obserai-agent'])
        self.assertEqual(container['livenessProbe']['exec']['command'], ['/usr/local/bin/obserai-agent', '--healthcheck'])
        self.assertEqual(container['resources']['limits']['memory'], '128Mi')

        cm = by_kind[('ConfigMap', 'obserai-agent')]
        self.assertNotIn('agent.py', cm['data'])
        self.assertIn('local-policy.json', cm['data'])
        self.assertIn('server.crt', cm['data'])

        role = by_kind[('Role', 'obserai-reader')]
        apps_rule = next(r for r in role['rules'] if r['apiGroups'] == ['apps'])
        self.assertIn('watch', apps_rule['verbs'])

        cr = by_kind[('ClusterRole', 'obserai-storage-reader')]
        node_rule = next(r for r in cr['rules'] if r['resources'] == ['nodes'])
        self.assertIn('watch', node_rule['verbs'])
        argo_rule = next(r for r in cr['rules'] if r['apiGroups'] == ['argoproj.io'])
        self.assertEqual(argo_rule['resources'], ['applications'])

    def test_legacy_python_image_remains_backward_compatible(self):
        env = {
            'id': 'legacy-cluster',
            'policy': {'enabled': True, 'namespaces': ['application']},
            'config': {
                'observe_namespaces': ['application'],
                'auto_namespaces': [],
                'agent_image': 'registry.example.com/infra/obserai-agent:v0.2.0',
            },
        }
        items = installer.render(
            env,
            {'token': 'tok', 'cert': 'crt', 'key': 'key', 'ca': 'ca'},
            Path(__file__).resolve().parent.parent,
            'https://console.example.com',
        )['items']
        by_kind = {(x['kind'], x['metadata']['name']): x for x in items}
        container = by_kind[('Deployment', 'obserai-agent')]['spec']['template']['spec']['containers'][0]
        self.assertEqual(container['command'], ['python', '-u', '/code/agent.py'])
        self.assertIn('agent.py', by_kind[('ConfigMap', 'obserai-agent')]['data'])


if __name__ == '__main__':
    unittest.main()
