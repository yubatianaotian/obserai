import copy, unittest
from unittest.mock import Mock
import agent

class ProductionAuthorization(unittest.TestCase):
    def setUp(self):
        self.c=agent.Controller.__new__(agent.Controller)
        self.c.ceiling={'deployment_allowlist':[{'namespace':'application','name':'web','uid':'deploy-1'}]}
        self.p={'metadata':{'namespace':'application','name':'web-pod','uid':'pod-1','ownerReferences':[{'controller':True,'kind':'ReplicaSet','name':'web-rs','uid':'rs-1'}]},'spec':{},'status':{'containerStatuses':[{'ready':True}],'conditions':[{'type':'Ready','status':'True'}]}}
        self.d={'metadata':{'uid':'deploy-1','name':'web'},'spec':{'replicas':1,'template':{'spec':{}}}}
        self.raw={('application','replicasets','web-rs'):{'metadata':{'uid':'rs-1','ownerReferences':[{'kind':'Deployment','controller':True,'name':'web','uid':'deploy-1'}]}},('application','deployments','web'):self.d}
    def test_uid_authorization_without_pod_rollout(self):
        self.assertTrue(self.c.authorized(self.p,self.raw))
        self.c.ceiling['deployment_allowlist'][0]['uid']='different';self.assertFalse(self.c.authorized(self.p,self.raw))
    def test_storage_scale_zero_and_pause_excluded(self):
        self.d['spec']['template']['spec']['volumes']=[{'persistentVolumeClaim':{'claimName':'data'}}]
        self.assertFalse(self.c.authorized(self.p,self.raw));self.d['spec']['template']['spec']={}
        self.d['spec']['replicas']=0;self.assertFalse(self.c.authorized(self.p,self.raw))
        self.d['spec']['replicas']=1;self.d['spec']['paused']=True;self.assertFalse(self.c.authorized(self.p,self.raw))
    def test_unknown_owner_and_pod_storage_rejected(self):
        p=copy.deepcopy(self.p);p['metadata']['ownerReferences'][0]['uid']='stale'
        self.assertFalse(self.c.authorized(p,self.raw))
        p=copy.deepcopy(self.p);p['spec']['volumes']=[{'hostPath':{'path':'/data'}}]
        self.assertFalse(self.c.authorized(p,self.raw))
        p['spec']['volumes']=[{'hostPath':{'path':'/etc/localtime'}}];self.assertTrue(self.c.authorized(p,self.raw))
        p['spec']['volumes']=[{'nfs':{'server':'storage','path':'/data'}}];self.assertFalse(self.c.authorized(p,self.raw))
    def test_healthy_pod_not_evicted_after_observation(self):
        self.c.kube=Mock(return_value=self.p)
        self.c.state={'first_seen':{'pod-1':0},'actions':{}}
        i={'kind':'Pod','namespace':'application','name':'web-pod','uid':'pod-1','opt_in':True,'reason':'CrashLoopBackOff'}
        from common import DEFAULT_POLICY
        with self.assertRaisesRegex(ValueError,'已恢复'):
            self.c.execute(i,{**DEFAULT_POLICY,'namespaces':['application']},{'errors':[]},{'pods':[self.p],'controllers':self.raw})
        self.assertEqual(self.c.kube.call_count,1);self.assertEqual(self.c.state['actions'],{})

if __name__=='__main__':unittest.main()
