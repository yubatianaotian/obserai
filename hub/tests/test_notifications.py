import json, sqlite3, tempfile, unittest
from unittest.mock import Mock, patch
import notifications as n

class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.db=self.tmp.name+'/test.db'
        with sqlite3.connect(self.db) as c:n.init(c)
        self.event={'action':'evict-pod','status':'executed','target':'Pod/test/u','ts':1700000000,'detail':'动作已提交','before':{'name':'demo','reason':'CrashLoopBackOff'}}
    def tearDown(self):self.tmp.cleanup()
    def queue(self,event=None):
        with sqlite3.connect(self.db) as c:return n.enqueue(c,'env/id','env','私有环境',event or self.event,'configured')
    def row(self):
        with sqlite3.connect(self.db) as c:c.row_factory=sqlite3.Row;return c.execute('SELECT * FROM notification_outbox').fetchone()
    def test_only_action_results_and_no_history(self):
        self.assertIsNone(self.row())
        self.assertFalse(self.queue({**self.event,'action':'demo-inject'}))
        self.assertFalse(self.queue({**self.event,'status':'prepared'}))
        self.assertTrue(self.queue());self.assertIsNotNone(self.row())
    def test_duplicate_report_and_sent_not_repeated(self):
        self.queue();self.queue();send=Mock()
        self.assertTrue(n.process_one(self.db,'hook','https://console',send));self.assertFalse(n.process_one(self.db,'hook','https://console',send));send.assert_called_once()
        self.assertEqual(self.row()['status'],'sent')
        payload=send.call_args.args[1];text=payload['content']['text']
        self.assertIn('等待恢复验证',text);self.assertIn('demo',text);self.assertIn('env/id',text)
    def test_retry_survives_new_connection_and_does_not_leak_url(self):
        self.queue();bad=Mock(side_effect=RuntimeError('secret webhook URL'))
        n.process_one(self.db,'hook','https://console',bad,now=100)
        r=self.row();self.assertEqual(r['status'],'pending');self.assertEqual(r['next_attempt'],115);self.assertNotIn('secret',r['last_error'])
        send=Mock();self.assertFalse(n.process_one(self.db,'hook','https://console',send,now=114))
        self.assertTrue(n.process_one(self.db,'hook','https://console',send,now=115));self.assertEqual(self.row()['status'],'sent')
    def test_success_result_checks_business_code(self):
        response=Mock();response.__enter__=Mock(return_value=response);response.__exit__=Mock(return_value=False)
        response.read=Mock(return_value=b'{"code":19024,"msg":"keyword required"}')
        with patch('urllib.request.urlopen',return_value=response):
            with self.assertRaises(ValueError):n.deliver('https://open.feishu.cn/open-apis/bot/v2/hook/test',{})
        with self.assertRaises(ValueError):n.deliver('http://other.example/hook',{})

if __name__=='__main__':unittest.main()
