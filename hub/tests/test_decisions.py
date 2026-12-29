import copy,hashlib,json,sqlite3,tempfile,time,unittest
import agent,decisions
from common import DEFAULT_POLICY,canonical

class ModelDecisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=self.tmp.name+'/db'
        self.env={'id':'test','name':'test','revision':2,'policy':copy.deepcopy(DEFAULT_POLICY),'config':{'auto_namespaces':['obserai-sandbox'],'demo':True}}
        self.p={'environment':'test','revision':2,'kind':'DemoCache','namespace':'obserai-sandbox','name':'cache','uid':'cache-uid','owner_uid':'','reason':'测试容量超过阈值','action':'cleanup-demo-cache','target_size':''}
        self.id=decisions.proposal_id(self.p)
        with self.connect() as c:
            c.execute('CREATE TABLE environments(id TEXT,policy TEXT,revision INTEGER,status TEXT,seen REAL)')
            c.execute('INSERT INTO environments VALUES(?,?,?,?,?)',('test',json.dumps(self.env['policy']),2,'active',time.time()))
            c.execute('CREATE TABLE audit(id TEXT,env TEXT,ts REAL,payload TEXT)');decisions.init(c)
    def connect(self):
        c=sqlite3.connect(self.db);c.row_factory=sqlite3.Row;return c
    def tearDown(self):self.tmp.cleanup()
    def queue(self,p=None):
        p=p or self.p
        with self.connect() as c:return decisions.ingest(c,self.env,{'proposals':[{'id':decisions.proposal_id(p),'proposal':p,'evidence':{'percent':95}}]})
    def result(self):
        with self.connect() as c:return decisions.results(c,self.env,[self.id])[self.id]
    def test_dedup_and_real_result_bound_to_environment(self):
        self.queue();self.queue()
        with self.connect() as c:self.assertEqual(c.execute('SELECT count(*) FROM ai_decisions').fetchone()[0],1)
        self.assertTrue(decisions.process_one(self.db,lambda e:('approved',0.97,'固定测试缓存，允许清理')))
        self.assertEqual(self.result()['status'],'approved');self.assertFalse(decisions.process_one(self.db))
        with self.connect() as c:self.assertEqual(decisions.results(c,{**self.env,'id':'other'},[self.id]),{})
    def test_model_timeout_is_closed_and_retry_is_limited(self):
        self.queue()
        def timeout(_):raise TimeoutError()
        decisions.process_one(self.db,timeout);self.assertEqual(self.result()['status'],'error')
        self.queue();self.assertFalse(decisions.process_one(self.db))
    def test_policy_change_invalidates_inflight_result(self):
        self.queue()
        def evaluate(_):
            with self.connect() as c:c.execute('UPDATE environments SET revision=3')
            return 'approved',1,'通过候选动作的检查'
        decisions.process_one(self.db,evaluate);self.assertEqual(self.result()['status'],'rejected')
    def test_scope_and_tampering_are_rejected(self):
        self.assertEqual(self.queue({**self.p,'namespace':'application'}),[])
        self.assertEqual(self.queue({**self.p,'environment':'other'}),[])
        self.assertEqual(self.queue({**self.p,'action':'run-shell'}),[])
    def test_strict_output_identity_and_confidence(self):
        obj={'decision':'approve','confidence':0.97,'reason':'固定测试文件可安全删除','action':self.p['action'],'resource_uid':self.p['uid']}
        self.assertEqual(decisions.parse(json.dumps(obj),self.p)[0],'approved')
        self.assertEqual(decisions.parse(json.dumps({**obj,'confidence':0.6}),self.p)[0],'deferred')
        for bad in ({**obj,'action':'shell'},{**obj,'resource_uid':'different'},{**obj,'confidence':True},{**obj,'extra':'unexpected'}):
            with self.assertRaises(ValueError):decisions.parse(json.dumps(bad),self.p)
        with self.assertRaises(ValueError):decisions.parse('I approve this action',self.p)

class AgentGateTests(unittest.TestCase):
    def setUp(self):
        self.c=agent.Controller.__new__(agent.Controller);self.c.state={'revision':7};self.c.ai_required=True;self.c.policy_until=time.time()+60
        self.i={'kind':'DemoCache','namespace':'obserai-sandbox','name':'cache','reason':'测试容量超过阈值'}
        self.p=self.c.proposal(self.i,{});self.id=hashlib.sha256(canonical(self.p)).hexdigest()
        self.d={'id':self.id,'status':'approved','confidence':0.99,'expires':time.time()+60,'model':'test','reason':'固定缓存允许清理'}
        self.c.ai_decisions={self.id:self.d}
    def test_valid_approval_and_changed_resource_or_policy(self):
        self.assertEqual(self.c.assert_ai(self.i,{}),self.d)
        with self.assertRaises(ValueError):self.c.assert_ai({**self.i,'name':'different'}, {})
        self.c.state['revision']=8
        with self.assertRaises(ValueError):self.c.assert_ai(self.i,{})
    def test_expired_pending_and_low_confidence_block_execution(self):
        for patch in ({'expires':time.time()-1},{'status':'pending'},{'status':'error'},{'confidence':0.5},{'id':'forged'}):
            self.c.ai_decisions={self.id:{**self.d,**patch}}
            with self.assertRaises(ValueError):self.c.assert_ai(self.i,{})
        self.c.ai_decisions={self.id:self.d};self.c.ai_required=False
        with self.assertRaises(ValueError):self.c.assert_ai(self.i,{})

if __name__=='__main__':unittest.main()
