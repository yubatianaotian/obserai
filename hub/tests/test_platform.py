import copy, json, os, tempfile, time, unittest
from pathlib import Path
from unittest.mock import Mock, patch
import agent
from common import DEFAULT_POLICY, check_envelope, effective_policy, envelope, pvc_target, validate_policy
from installer import render

class PolicyTests(unittest.TestCase):
    def test_ceiling_is_intersection(self):
        p=effective_policy({**DEFAULT_POLICY,'namespaces':['application','obserai-sandbox'],'pvc_expand':True,'max_actions_per_day':10,'cooldown_seconds':60}, {'auto_namespaces':['obserai-sandbox'],'pod_restart':True,'pvc_expand':False,'max_actions_per_day':2,'cooldown_seconds':300})
        self.assertEqual(p['namespaces'],['obserai-sandbox']);self.assertFalse(p['pvc_expand'])
        self.assertEqual(p['max_actions_per_day'],2);self.assertEqual(p['cooldown_seconds'],300)
    def test_reject_unknown_and_system_namespaces(self):
        for p in ({'command':'sh'},{'namespaces':['kube-system']},{'enabled':'true'},{'max_actions_per_day':True}):
            with self.assertRaises(ValueError):validate_policy(p)
    def test_authentic_expiring_message(self):
        packet=envelope({'environment':'one','revision':1},'secret')
        self.assertEqual(check_envelope(packet,'secret')['environment'],'one')
        with self.assertRaises(ValueError):check_envelope(packet,'another')
        with self.assertRaises(ValueError):check_envelope(packet,'secret',time.time()+120)
        packet['message']['environment']='two'
        with self.assertRaises(ValueError):check_envelope(packet,'secret')

def pvc():
    return {'metadata':{'namespace':'test','name':'cache','uid':'pv1','resourceVersion':'7','labels':{'obserai.io/auto':'true'}},'spec':{'storageClassName':'csi','resources':{'requests':{'storage':'10Gi'}}},'status':{'phase':'Bound','capacity':{'storage':'10Gi'}}}

class StorageTests(unittest.TestCase):
    def test_growth_and_preconditions(self):
        p=pvc();self.assertEqual(pvc_target(p,{'allowVolumeExpansion':True},DEFAULT_POLICY),'12Gi')
        for obj,sc in [(p,{}),({**p,'status':{'phase':'Pending'}},{'allowVolumeExpansion':True})]:
            with self.assertRaises(ValueError):pvc_target(obj,sc,DEFAULT_POLICY)
        for change in ({'ownerReferences':[{'kind':'StatefulSet'}]},{'labels':{}},{'annotations':{'argocd.argoproj.io/tracking-id':'x'}}):
            obj=copy.deepcopy(p);obj['metadata'].update(change)
            with self.assertRaises(ValueError):pvc_target(obj,{'allowVolumeExpansion':True},DEFAULT_POLICY)
        with self.assertRaises(ValueError):pvc_target(p,{'allowVolumeExpansion':True},{**DEFAULT_POLICY,'pvc_max_gib':11})

class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.old=agent.STATE_PATH;agent.STATE_PATH=Path(self.temp.name)/'state.json'
        self.c=agent.Controller.__new__(agent.Controller);self.c.state={'actions':{},'audit':[],'first_seen':{},'done':{},'revision':0};self.c.ceiling={'demo':False};self.c.kube=Mock()
        self.c.assert_ai=Mock(return_value={'id':'unit','model':'unit','reason':'isolated executor test','confidence':1})
        self.policy={**DEFAULT_POLICY,'namespaces':['test']}
    def tearDown(self):agent.STATE_PATH=self.old;self.temp.cleanup()
    def test_observe_only_and_grace(self):
        i={'kind':'Pod','namespace':'application','name':'p','uid':'u','opt_in':True,'reason':'CrashLoopBackOff'}
        with self.assertRaisesRegex(ValueError,'仅监测'):self.c.eligible(i,self.policy,{'errors':[]})
        i['namespace']='test'
        with self.assertRaisesRegex(ValueError,'观察期'):self.c.eligible(i,self.policy,{'errors':[]})
        self.c.state['first_seen']['u']=time.time()-130
        self.c.eligible(i,self.policy,{'errors':[]})
        i['opt_in']=False
        with self.assertRaisesRegex(ValueError,'显式授权'):self.c.eligible(i,self.policy,{'errors':[]})
    def test_budget_fuse_and_daily(self):
        a={'key':'x','status':'pending','ts':time.time()-1000};self.c.state['actions']['a']=a
        with self.assertRaisesRegex(ValueError,'验证'):self.c.budget('x',self.policy)
        a['status']='failed';a['ts']=time.time()-2000
        with self.assertRaisesRegex(ValueError,'熔断'):self.c.budget('x',self.policy)
        a['status']='recovered';self.c.state['actions']['b']={**a,'ts':time.time()-3000}
        with self.assertRaisesRegex(ValueError,'上限'):self.c.budget('x',self.policy)
    def test_pvc_patch_preconditions_and_persistence(self):
        obj=pvc();i={'kind':'PVC','namespace':'test','name':'cache','uid':'pv1','opt_in':True,'percent':95,'metric':{'age':1}}
        self.c.execute(i,{**self.policy,'pvc_expand':True},{'errors':[]},{'pvcs':[obj],'storageclasses':{'csi':{'allowVolumeExpansion':True}}})
        call=self.c.kube.call_args;self.assertEqual(call.args[1],'PATCH');self.assertEqual(call.args[2][0],{'op':'test','path':'/metadata/uid','value':'pv1'})
        self.assertEqual(call.args[2][-1]['value'],'12Gi')
        data=json.loads(agent.STATE_PATH.read_text());self.assertEqual(len(data['actions']),1)
        with self.assertRaises(ValueError):self.c.execute(i,{**self.policy,'pvc_expand':True},{'errors':[]},{'pvcs':[obj],'storageclasses':{'csi':{'allowVolumeExpansion':True}}})
        self.assertEqual(self.c.kube.call_count,1)
    def test_api_rejection_is_not_success(self):
        obj=pvc();self.c.kube.side_effect=RuntimeError('PDB or API denied')
        i={'kind':'PVC','namespace':'test','name':'cache','uid':'pv1','opt_in':True,'percent':95,'metric':{'age':1}}
        self.c.execute(i,{**self.policy,'pvc_expand':True},{'errors':[]},{'pvcs':[obj],'storageclasses':{'csi':{'allowVolumeExpansion':True}}})
        self.assertEqual(next(iter(self.c.state['actions'].values()))['status'],'blocked')
        self.assertNotIn('recovered',[a['status'] for a in self.c.state['audit']])
    def test_recovery_requires_new_ready_replica(self):
        a={'id':'a','kind':'Pod','key':'x','namespace':'test','resource_uid':'old','owner':{'uid':'dep'},'existing_uids':['old','healthy'],'status':'pending','ts':time.time(),'verify_seconds':900}
        self.c.state['actions']['a']=a;self.c.owner=Mock(return_value={'uid':'dep'})
        def pod(uid,ready=True):return {'metadata':{'namespace':'test','name':uid,'uid':uid},'status':{'phase':'Running','containerStatuses':[{'ready':ready}],'conditions':[{'type':'Ready','status':'True' if ready else 'False'}]}}
        raw={'pods':[pod('healthy')],'controllers':{}}
        self.c.verify_actions({},raw);self.assertEqual(a['status'],'pending')
        raw['pods'].append(pod('new',False));self.c.verify_actions({},raw);self.assertEqual(a['status'],'pending')
        raw['pods'][-1]=pod('new');self.c.verify_actions({},raw);self.assertEqual(a['status'],'recovered')
    def test_resize_requires_filesystem_and_fresh_metrics(self):
        a={'id':'a','kind':'PVC','key':'x','namespace':'test','resource_uid':'pv1','target_size':'12Gi','threshold':90,'status':'pending','ts':time.time(),'verify_seconds':900}
        self.c.state['actions']['a']=a;obj=pvc();obj['status']['capacity']['storage']='12Gi'
        metrics={'volumes':[{'uid':'pv1','fresh':False,'capacity':12*1024**3,'percent':50}]}
        self.c.verify_actions(metrics,{'pvcs':[obj]});self.assertEqual(a['status'],'pending')
        metrics['volumes'][0]['fresh']=True;self.c.verify_actions(metrics,{'pvcs':[obj]});self.assertEqual(a['status'],'recovered')
    def test_startup_grace_and_sidecar_container_selection(self):
        import datetime
        now=1800000000.0
        iso=lambda ts:datetime.datetime.fromtimestamp(ts,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        fresh_pod={
            'metadata':{'creationTimestamp':iso(now-15)},
            'spec':{'containers':[{'name':'app-analysis-rpc','readinessProbe':{'initialDelaySeconds':15,'periodSeconds':10,'failureThreshold':3}}]},
            'status':{'phase':'Running','containerStatuses':[
                {'name':'daprd','ready':False,'restartCount':0,'state':{'running':{'startedAt':iso(now-12)}}},
                {'name':'app-analysis-rpc','ready':False,'restartCount':0,'state':{'running':{'startedAt':iso(now-10)}}},
            ]},
        }
        self.assertTrue(agent.pod_in_startup_grace(fresh_pod,'ProbeNotReady',0,now=now))
        self.assertFalse(agent.pod_in_startup_grace(fresh_pod,'ProbeNotReady',1,now=now))
        self.assertFalse(agent.pod_in_startup_grace(fresh_pod,'CrashLoopBackOff',0,now=now))
        self.assertFalse(agent.pod_in_startup_grace(fresh_pod,'ProbeNotReady',0,now=now+60))
        self.assertEqual(agent.select_diagnostic_container(fresh_pod)['name'],'app-analysis-rpc')
        # When app container is Ready and only sidecar is failing, select the sidecar.
        sidecar_fail=copy.deepcopy(fresh_pod)
        sidecar_fail['status']['containerStatuses'][1]['ready']=True
        self.assertEqual(agent.select_diagnostic_container(sidecar_fail)['name'],'daprd')

class InstallerTests(unittest.TestCase):
    def test_no_business_writes_or_secret_reads(self):
        env={'id':'private','policy':DEFAULT_POLICY,'config':{'observe_namespaces':['application','obserai-sandbox'],'auto_namespaces':['obserai-sandbox'],'allow_pvc_expand':False}}
        items=render(env,{'token':'x','cert':'cert','key':'key','ca':'ca'},Path(__file__).resolve().parent.parent,'https://console.example.com')['items']
        for item in items:
            for rule in item.get('rules',[]):
                self.assertNotIn('secrets',rule['resources']);self.assertNotIn('pods/exec',rule['resources'])
                if item['metadata'].get('namespace')=='application':self.assertTrue(set(rule['verbs'])<=set(['get','list','watch']))
        cm=next(i for i in items if i['kind']=='ConfigMap');local=json.loads(cm['data']['local-policy.json'])
        self.assertEqual(local['auto_namespaces'],['obserai-sandbox']);self.assertFalse(local['pvc_expand']);self.assertFalse(local['demo'])

if __name__=='__main__':unittest.main()
