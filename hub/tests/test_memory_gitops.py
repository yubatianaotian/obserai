import base64,copy,datetime,json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import Mock,patch
import agent,memory_gitops as m
from common import DEFAULT_POLICY,effective_policy

class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.token=Path(self.tmp.name)/'token';self.token.write_text('unit-token')
        self.patch=patch.object(m,'TOKEN',self.token);self.patch.start()
        self.argopatch=patch.object(m,'ARGO_TOKEN',self.token);self.argopatch.start()
        self.c=agent.Controller.__new__(agent.Controller);self.c.state={'actions':{},'oom_history':{},'revision':1}
        self.route={'namespace':'application','name':'web','uid':'d1','containers':{'web':{'max_bytes':2*1024**3}},
            'app':'web','app_uid':'a1','repoURL':'git@gitlab.example.com:sre/gitops-prod.git','path':'applications/web/prod','targetRevision':'main',
            'kustomization':{'resources':['../base']},'kustomization_sha256':m.digest('resources:\n- ../base\n')}
        self.c.ceiling={'memory_gitops':{'enabled':True,'api':'https://gitlab.example.com/api/v4','project':'sre/gitops-prod','branch':'main','routes':[self.route]}}
        self.d={'metadata':{'name':'web','namespace':'application','uid':'d1','generation':1},'spec':{'replicas':1,'template':{'spec':{'containers':[{'name':'web','resources':{'limits':{'memory':'1Gi'},'requests':{'memory':'64Mi'}}}]}}}}
        self.pod={'metadata':{'name':'web-abc-xyz','namespace':'application','uid':'p1'},'spec':{'nodeName':'node'},'status':{'containerStatuses':[]}}
        self.c.owner=Mock(return_value={'namespace':'application','name':'web','uid':'d1'})
        self.i={'kind':'Memory','namespace':'application','name':'web','uid':'d1','container':'web','oom_latest':time.time(),'oom_count':2,'reason':'重复OOM'}
        self.raw={'controllers':{('application','deployments','web'):self.d},'pods':[self.pod]}
        self.app={'metadata':{'uid':'a1','resourceVersion':'1'},'spec':{'source':{k:self.route[k] for k in ('repoURL','path','targetRevision')},'destination':{'namespace':'application'}},'status':{'sync':{'status':'Synced','revision':'head'},'health':{'status':'Healthy'}}}
        self.c.kube=Mock(side_effect=self.kube)
    def tearDown(self):self.patch.stop();self.argopatch.stop();self.tmp.cleanup()
    def kube(self,path,*args,**kw):
        if '/applications/' in path:return self.app
        if '/metrics.k8s.io/' in path:return {'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'usage':{'memory':'8Gi'}}
        return {'status':{'allocatable':{'memory':'32Gi'}}}
    def prom(self,c,q):
        v=0 if 'deriv(' in q or 'timestamp(' in q else (8*1024**3 if 'resource_requests' in q else 0.9*1024**3)
        return [{'value':[time.time(),str(v)]}]
    def plan(self):
        with patch.object(m,'GitLab') as g,patch.object(m,'prom',side_effect=self.prom):
            g.return_value.head.return_value='head';return m.plan(self.c,self.i,self.raw)
    def test_bound_target_and_no_pod_patch(self):
        p=self.plan();self.assertEqual(p['limit'],'1280Mi');self.assertEqual(p['request'],'820Mi')
        self.assertTrue(all(len(call.args)==1 for call in self.c.kube.call_args_list))
        self.i['memory_plan']=p;proposal=self.c.proposal(self.i,self.raw)
        self.assertEqual(proposal['action'],'resize-memory-gitops');self.assertIn('1280Mi',proposal['target_size'])
    def test_missing_credentials_and_capacity_fail_closed(self):
        self.token.unlink()
        with self.assertRaisesRegex(ValueError,'凭据'):self.plan()
        self.token.write_text('unit')
        self.c.kube=Mock(side_effect=lambda path,*a,**kw:({'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'usage':{'memory':'31Gi'}} if '/metrics.k8s.io/' in path else self.kube(path,*a,**kw)))
        with self.assertRaisesRegex(ValueError,'余量'):self.plan()
    def test_leak_and_cap_rejected(self):
        with patch.object(m,'prom',side_effect=lambda c,q:[{'value':[time.time(),'0' if 'timestamp(' in q else str(1024**3)]}]):
            with self.assertRaisesRegex(ValueError,'泄漏'):m.plan(self.c,self.i,self.raw)
        self.route['containers']['web']['max_bytes']=1024**3
        with self.assertRaisesRegex(ValueError,'上限'):self.plan()
    def test_argo_drift_and_storage_rejected(self):
        self.app['status']['sync']['status']='OutOfSync'
        with self.assertRaisesRegex(ValueError,'已有变更'):self.plan()
        self.app['status']['sync']['status']='Synced';self.d['spec']['template']['spec']['volumes']=[{'name':'data','persistentVolumeClaim':{'claimName':'db'}}]
        with self.assertRaisesRegex(ValueError,'持久存储'):self.plan()
    def test_distinct_ooms_only_and_old_history_ignored(self):
        stamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.pod['status']['containerStatuses']=[{'name':'web','restartCount':100,'lastState':{'terminated':{'reason':'OOMKilled','finishedAt':stamp}}}]
        self.assertEqual(m.observe(self.c,[self.pod],self.raw['controllers']),[])
        self.assertEqual(m.observe(self.c,[self.pod],self.raw['controllers']),[])
        term=self.pod['status']['containerStatuses'][0]['lastState']['terminated'];term['finishedAt']=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=60)).isoformat()
        self.assertEqual(m.observe(self.c,[self.pod],self.raw['controllers'])[0]['oom_count'],2)
        self.c.state['oom_history']={};term['finishedAt']='2020-01-01T00:00:00Z'
        self.assertEqual(m.observe(self.c,[self.pod],self.raw['controllers']),[])
    def test_failed_attempt_fuses_and_policy_cannot_expand_local_scope(self):
        self.c.state['actions']={'a':{'key':m.key(self.i),'status':'blocked','ts':time.time()-90000}}
        with self.assertRaisesRegex(ValueError,'熔断'):m.budget(self.c,self.i)
        self.assertFalse(effective_policy({**DEFAULT_POLICY,'memory_resize':True},{})['memory_resize'])
    def test_git_race_prevents_commit(self):
        p=self.plan()
        with patch.object(m,'GitLab') as g:
            g.return_value.head.return_value='changed'
            with self.assertRaisesRegex(ValueError,'版本变化'):m.commit(self.c,self.i,p)
            g.return_value.call.assert_not_called()
    def test_atomic_commit_only_two_known_files(self):
        p=self.plan()
        with patch.object(m,'GitLab') as g:
            api=g.return_value;api.head.return_value='head';api.file.return_value={'content':base64.b64encode(b'resources:\n- ../base\n').decode(),'last_commit_id':'last'};api.call.return_value={'id':'new','parent_ids':['head']}
            self.assertEqual(m.commit(self.c,self.i,p),'new')
            actions=api.call.call_args.args[1]['actions'];self.assertEqual(len(actions),2)
            self.assertEqual(actions[0]['last_commit_id'],'last');self.assertEqual(actions[1]['action'],'create')
            patchfile=json.loads(actions[1]['content']);self.assertEqual(patchfile['spec']['template']['spec']['containers'][0]['resources']['limits']['memory'],'1280Mi')
    def test_sync_pinned_selective_no_prune(self):
        p=self.plan();self.c.kube=Mock(return_value=self.app)
        with patch.object(m,'argo_sync') as sync:
            m.sync(self.c,self.i,p,'new')
            operation=sync.call_args.args[2]
        self.assertEqual(self.c.kube.call_count,1)
        self.assertEqual(operation['revision'],'new');self.assertFalse(operation['prune'])
        self.assertEqual(operation['resources'],[{'group':'apps','kind':'Deployment','name':'web','namespace':'application'}])
    def test_verification_requires_real_pods_and_continuous_healthy_window(self):
        p=self.plan();self.d['spec']['template']['spec']['containers'][0]['resources']={'limits':{'memory':p['limit']},'requests':{'memory':p['request']}}
        self.d['status']={'observedGeneration':1,'updatedReplicas':1,'availableReplicas':1,'replicas':1}
        self.app['status']['operationState']={'phase':'Succeeded','syncResult':{'revision':'new'}}
        a={'namespace':'application','name':'web','resource_uid':'d1','memory_plan':p,'git_commit':'new','ts':time.time()-1200,'stable_since':time.time()-1000}
        self.raw['pods']=[]
        self.assertFalse(m.verify(self.c,a,{},self.raw));self.assertNotIn('stable_since',a)
        self.raw['pods']=[self.pod];self.c.pod_summary=Mock(return_value={'ready':True})
        self.assertFalse(m.verify(self.c,a,{},self.raw))
        a['stable_since']=time.time()-901
        self.assertTrue(m.verify(self.c,a,{},self.raw))
        self.c.state['oom_history']={'d1/web':{'new-oom':time.time()}}
        self.assertFalse(m.verify(self.c,a,{},self.raw));self.assertNotIn('stable_since',a)

if __name__=='__main__':unittest.main()
