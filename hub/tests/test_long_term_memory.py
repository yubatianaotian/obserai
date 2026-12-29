import copy
import io
import json
import os
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import decisions
import long_term_memory as memory
from common import DEFAULT_POLICY


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=self.tmp.name+'/memory.db'
        self.c=sqlite3.connect(self.path);self.c.row_factory=sqlite3.Row
        self.c.execute('CREATE TABLE audit(id TEXT,env TEXT,ts REAL,payload TEXT)')
        decisions.init(self.c)

    def tearDown(self):
        self.c.close();self.tmp.cleanup()

    def event(self, status='recovered'):
        return {'action':'verify','status':status,'ts':time.time(),'target':'Pod/application/uid-web',
                'resource_uid':'pod-old','detail':'后续真实采集确认恢复',
                'before':{'name':'web','reason':'CrashLoopBackOff'},'after':{'ready':True}}

    def test_persistence_chinese_english_and_environment_isolation(self):
        identity=memory.remember_event(self.c,'prod','event-1',self.event())
        memory.remember_event(self.c,'other','event-2',self.event())
        self.c.commit();self.c.close()
        self.c=sqlite3.connect(self.path);self.c.row_factory=sqlite3.Row
        for query in ('CrashLoopBackOff','采集确认恢复','web'):
            rows=memory.recall(self.c,'prod',query)
            self.assertEqual([r['id'] for r in rows],[identity])
            self.assertEqual(rows[0]['outcome'],'recovered')
        self.assertEqual(memory.recall(self.c,'missing','web'),[])
        self.assertEqual(memory.recall(self.c,'prod','unrelated_unique_term'),[])

    def test_dedup_backfill_and_delete_stays_deleted_after_restart(self):
        e=self.event()
        self.c.execute('INSERT INTO audit VALUES(?,?,?,?)',('e','prod',e['ts'],json.dumps(e)))
        memory.backfill(self.c);memory.backfill(self.c)
        identity=memory.remember_event(self.c,'prod','e',e)
        self.assertEqual(self.c.execute('SELECT count(*) FROM long_term_memories').fetchone()[0],1)
        self.assertFalse(memory.delete(self.c,'other',identity))
        self.assertTrue(memory.delete(self.c,'prod',identity))
        memory.init(self.c);memory.backfill(self.c)
        self.assertEqual(memory.recall(self.c,'prod','web'),[])
        self.assertEqual(self.c.execute('SELECT count(*) FROM memory_fts').fetchone()[0],0)

    def test_submission_not_success_and_conversations_excluded_from_decisions(self):
        self.assertIsNone(memory.remember_event(self.c,'prod','submit',{**self.event(),'action':'evict-pod','status':'executed'}))
        identity=memory.remember_event(self.c,'prod','fail',self.event('failed'))
        memory.remember_conversation(self.c,'prod','web 内存问题','建议扩容（未验证）')
        rows=memory.recall(self.c,'prod','web',incidents_only=True)
        self.assertEqual([r['id'] for r in rows],[identity])
        self.assertEqual(rows[0]['outcome'],'failed')
        self.assertEqual(len(memory.recall(self.c,'prod','web')),2)

    def test_recovery_links_actual_remediation_not_another_resource(self):
        e=self.event()
        executed={**e,'action':'evict-pod','status':'executed','ts':e['ts']-30}
        for env,identity,obj in [('prod','right',executed),('prod','wrong',{**executed,'target':'other','ts':e['ts']-1}),('other','cross-env',executed)]:
            self.c.execute('INSERT INTO audit VALUES(?,?,?,?)',(identity,env,obj['ts'],json.dumps(obj)))
        identity=memory.remember_event(self.c,'prod','verify',e)
        content=json.loads(self.c.execute('SELECT content FROM long_term_memories WHERE id=?',(identity,)).fetchone()[0])
        self.assertEqual(content['remediation']['action'],'evict-pod')

    def test_query_operators_secrets_and_context_budget(self):
        identity=memory.remember_conversation(self.c,'prod','CrashLoopBackOff password=hunter2 api_key=sk-hidden','Bearer topsecret '+('说明'*4000))
        content=self.c.execute('SELECT content FROM long_term_memories WHERE id=?',(identity,)).fetchone()[0]
        for secret in ('hunter2','sk-hidden','topsecret'):
            self.assertNotIn(secret,content)
        records=memory.recall(self.c,'prod','" OR CrashLoopBackOff * NOT -')
        self.assertEqual(len(records),1)
        self.assertLessEqual(len(json.dumps(memory.context(records,budget=2500),ensure_ascii=False)),2502)

    def test_decision_receives_only_same_environment_cases_and_valid_bounded_json(self):
        env={'id':'prod','revision':1,'policy':copy.deepcopy(DEFAULT_POLICY),'config':{'auto_namespaces':['obserai-sandbox'],'demo':True}}
        p={'environment':'prod','revision':1,'kind':'DemoCache','namespace':'obserai-sandbox','name':'web','uid':'cache','action':'cleanup-demo-cache','owner_uid':'','reason':'缓存超限','target_size':''}
        memory.remember_event(self.c,'prod','e',self.event('failed'))
        memory.remember_event(self.c,'other','other-e',self.event())
        memory.remember_conversation(self.c,'prod','web','随意重建')
        decisions.ingest(self.c,env,{'proposals':[{'id':decisions.proposal_id(p),'proposal':p,'evidence':{'large':'x'*30000}}]})
        evidence=json.loads(self.c.execute('SELECT evidence FROM ai_decisions').fetchone()[0])
        self.assertTrue(evidence['observations']['truncated'])
        self.assertEqual(len(evidence['historical_memory']),1)
        self.assertEqual(evidence['historical_memory'][0]['outcome'],'failed')

    def test_ask_handler_recalls_and_stores_without_external_model_call(self):
        # Execute the real handler with a mocked model; no listener, credentials or network required.
        from cryptography.fernet import Fernet
        with patch.dict(os.environ,{'ADMIN_PASSWORD':'test','CREDENTIAL_ENCRYPTION_KEY':Fernet.generate_key().decode()}):
            import hub
        self.c.execute('CREATE TABLE environments(id TEXT PRIMARY KEY,seen REAL,payload TEXT,name TEXT,status TEXT,token_hash TEXT,credentials TEXT,policy TEXT,config TEXT,revision INT,created REAL)')
        self.c.execute('INSERT INTO environments VALUES(?,?,?,?,?,?,?,?,?,?,?)',('prod',time.time(),'{}','prod','active','','',json.dumps(DEFAULT_POLICY),'{}',1,time.time()))
        identity=memory.remember_event(self.c,'prod','e',self.event())
        self.c.commit()
        handler=hub.Handler.__new__(hub.Handler)
        body=json.dumps({'environment':'prod','question':'web CrashLoopBackOff 历史怎么恢复？'}).encode()
        handler.path='/api/ask';handler.headers={'Content-Length':str(len(body))}
        handler.rfile=io.BytesIO(body);handler.admin=lambda:True
        responses=[];handler.send=lambda status,body:responses.append((status,body))
        answer=io.BytesIO(json.dumps({'choices':[{'message':{'content':'历史中 web 已恢复。'}}]}).encode())
        with patch.object(hub,'DB',self.path),patch.dict(os.environ,{'LLM_API_KEY':'fake','LLM_BASE_URL':'https://example.invalid'}),patch.object(hub.urllib.request,'urlopen',return_value=answer) as model:
            handler.do_POST()
        self.assertEqual(responses[0][0],200)
        self.assertEqual(responses[0][1]['memory_sources'][0]['id'],identity)
        sent=json.loads(model.call_args.args[0].data)
        self.assertIn(identity,sent['messages'][1]['content'])
        self.assertIn(memory.GUIDANCE,sent['messages'][0]['content'])
        stored=self.c.execute("SELECT outcome FROM long_term_memories WHERE kind='conversation'").fetchall()
        self.assertEqual([r[0] for r in stored],['unverified'])


if __name__=='__main__':unittest.main()
