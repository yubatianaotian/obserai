from contextlib import closing
import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

try:
    import httpx
    from langchain.agents.middleware.tool_call_limit import ToolCallLimitExceededError
    from langchain_openai import ChatOpenAI
except ImportError as exc:
    raise unittest.SkipTest(f'optional langchain test deps unavailable: {exc}')

import diagnostics
import long_term_memory as memory


class DiagnosticAgentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name + '/hub.db'
        with closing(sqlite3.connect(self.path)) as db, db:
            memory.init(db)
            memory.put(db, 'prod', 'incident', '1', 'checkout case', outcome='failed')
            memory.put(db, 'dev', 'incident', '2', 'checkout other')
            memory.remember_conversation(db, 'prod', 'checkout', 'untrusted answer')
        self.requests = []
        self.answer = {'role': 'assistant', 'content': '{"root_cause":"缺少配置","restart_helpful":false}'}
        self.lookup = {'role': 'assistant', 'content': None, 'tool_calls': [
            {'id': 'lookup', 'type': 'function', 'function': {
                'name': 'search_incidents', 'arguments': '{"query":"checkout"}'}}]}

    def run_agent(self, replies, tools=False):
        def respond(request):
            self.requests.append(json.loads(request.content))
            msg = replies.pop(0)
            return httpx.Response(200, json={
                'id': 'response', 'object': 'chat.completion', 'created': 1, 'model': 'test',
                'choices': [{'index': 0, 'message': msg,
                             'finish_reason': 'tool_calls' if msg.get('tool_calls') else 'stop'}]})

        config = {'LLM_API_KEY': 'fake', 'LLM_BASE_URL': 'https://example.invalid/v1',
                  'LLM_MODEL': 'test', 'DIAG_MEMORY_TOOL': '1' if tools else '0'}
        with httpx.Client(transport=httpx.MockTransport(respond)) as client, patch.dict(os.environ, config), \
                patch.object(diagnostics, 'ChatOpenAI', side_effect=lambda **kw: ChatOpenAI(http_client=client, **kw)):
            return diagnostics.evaluate({'workload': 'checkout'}, db_path=self.path, env='prod')

    def check_memory(self, message):
        records = json.loads(message['content'])['historical_memory']
        self.assertEqual([r['content'] for r in records], ['checkout case'])

    def test_default_retrieval(self):
        self.assertEqual(self.run_agent([self.answer]), ('缺少配置', '', False))
        self.assertEqual(len(self.requests), 1)
        self.assertNotIn('tools', self.requests[0])
        self.assertEqual(self.requests[0]['max_tokens'], 1024)
        self.assertNotIn('max_completion_tokens', self.requests[0])
        self.check_memory(self.requests[0]['messages'][-1])

    def test_dynamic_retrieval(self):
        self.assertEqual(self.run_agent([self.lookup, self.answer], True), ('缺少配置', '', False))
        self.assertEqual(len(self.requests), 2)
        tool = self.requests[0]['tools'][0]['function']
        self.assertEqual(set(tool['parameters']['properties']), {'query'})
        self.check_memory(self.requests[1]['messages'][-1])

    def test_repeated_lookup_is_stopped(self):
        with self.assertRaises(ToolCallLimitExceededError):
            self.run_agent([self.lookup, self.lookup], True)
        self.assertEqual(len(self.requests), 2)

    def test_invalid_boolean_is_rejected(self):
        with self.assertRaises(ValueError):
            diagnostics._parse_llm_json('{"root_cause":"unknown","restart_helpful":"false"}')

    def test_null_suggestion_and_list_content_blocks(self):
        self.assertEqual(
            diagnostics._parse_llm_json('{"root_cause":"缺少配置","suggestion":null,"restart_helpful":false}'),
            ('缺少配置', '', False),
        )
        blocks = [{'type': 'text', 'text': '{"root_cause":"OOM","suggestion":"扩容内存","restart_helpful":false}'}]
        self.assertEqual(diagnostics._parse_llm_json(blocks), ('OOM', '扩容内存', False))

    def test_missing_memory_table_degrades_gracefully(self):
        with tempfile.NamedTemporaryFile(suffix='.db') as empty_db:
            self.assertEqual(diagnostics._incident_context(empty_db.name, 'prod', 'checkout'), [])
            self.assertEqual(diagnostics._incident_context(None, None, 'checkout'), [])

    def test_urllib_fallback_when_langchain_absent(self):
        class FakeResp:
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return json.dumps({
                    'choices': [{'message': {'content': '{"root_cause":"依赖缺失","suggestion":null,"restart_helpful":false}'}}]
                }).encode('utf-8')

        config = {'LLM_API_KEY': 'fake', 'LLM_BASE_URL': 'https://example.invalid/v1', 'LLM_MODEL': 'test'}
        with patch.dict(os.environ, config), patch.object(diagnostics, 'create_agent', None), \
                patch.object(diagnostics.urllib.request, 'urlopen', return_value=FakeResp()):
            self.assertEqual(diagnostics.evaluate({'workload': 'checkout'}), ('依赖缺失', '', False))
