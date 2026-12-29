"""Render a complete, namespace-scoped Kubernetes installer, including its local ceiling."""
import json
from pathlib import Path
from common import validate_policy

IMAGE='registry.example.com/infra/obserai-agent:v0.2.0'

def render(environment, credentials, source, hub):
    config=environment['config'];policy=validate_policy(environment['policy'])
    ceiling={'auto_namespaces':config['auto_namespaces'],'observe_namespaces':config['observe_namespaces'],
             'pod_restart':True,'pvc_expand':config.get('allow_pvc_expand',False),'demo_cleanup':False,
             'pvc_max_gib':config.get('pvc_max_gib',200),'max_actions_per_day':2,'cooldown_seconds':300,
             'demo':False,'deployment_allowlist':config.get('deployment_allowlist',[]),'auto_authorize_deployments':not bool(config.get('deployment_allowlist'))}
    result=[]
    def add(api,kind,name,ns=None,**extra):
        result.append({'apiVersion':api,'kind':kind,'metadata':{'name':name,**({'namespace':ns} if ns else {})},**extra})
    add('v1','Namespace','obserai-system')
    add('v1','ServiceAccount','obserai-agent','obserai-system')
    for ns in sorted(set(config['observe_namespaces'])|set(config['auto_namespaces'])):
        rules=[{'apiGroups':[''],'resources':['pods','persistentvolumeclaims','events'],'verbs':['get','list','watch']},{'apiGroups':[''],'resources':['pods/log'],'verbs':['get']},
               {'apiGroups':['apps'],'resources':['replicasets','deployments','statefulsets','daemonsets'],'verbs':['get','list']}]
        if ns in config['auto_namespaces']:
            rules.append({'apiGroups':[''],'resources':['pods/eviction'],'verbs':['create']})
            if ceiling['pvc_expand']:rules.append({'apiGroups':[''],'resources':['persistentvolumeclaims'],'verbs':['patch']})
        add('rbac.authorization.k8s.io/v1','Role','obserai-reader',ns,rules=rules)
        add('rbac.authorization.k8s.io/v1','RoleBinding','obserai-reader',ns,
            roleRef={'apiGroup':'rbac.authorization.k8s.io','kind':'Role','name':'obserai-reader'},
            subjects=[{'kind':'ServiceAccount','name':'obserai-agent','namespace':'obserai-system'}])
    add('rbac.authorization.k8s.io/v1','ClusterRole','obserai-storage-reader',rules=[{'apiGroups':['storage.k8s.io'],'resources':['storageclasses'],'verbs':['get','list']},{'apiGroups':[''],'resources':['nodes'],'verbs':['get','list']},{'apiGroups':[''],'resources':['nodes/proxy'],'verbs':['get']}])
    add('rbac.authorization.k8s.io/v1','ClusterRoleBinding','obserai-storage-reader',roleRef={'apiGroup':'rbac.authorization.k8s.io','kind':'ClusterRole','name':'obserai-storage-reader'},subjects=[{'kind':'ServiceAccount','name':'obserai-agent','namespace':'obserai-system'}])
    add('v1','Secret','obserai-credentials','obserai-system',stringData={'AGENT_TOKEN':credentials['token']})
    add('v1','Secret','obserai-console-client','obserai-system',stringData={'client.crt':credentials['cert'],'client.key':credentials['key']})
    add('v1','ConfigMap','obserai-agent','obserai-system',data={'agent.py':(source/'agent.py').read_text(),'common.py':(source/'common.py').read_text(),'memory_gitops.py':(source/'memory_gitops.py').read_text(),'git_ssh.py':(source/'git_ssh.py').read_text(),'server.crt':credentials['ca'],'local-policy.json':json.dumps(ceiling)})
    add('v1','PersistentVolumeClaim','obserai-agent-state','obserai-system',spec={'accessModes':['ReadWriteOnce'],'resources':{'requests':{'storage':'64Mi'}}})
    add('apps/v1','Deployment','obserai-agent','obserai-system',spec={'replicas':1,'strategy':{'type':'Recreate'},'selector':{'matchLabels':{'app':'obserai-agent'}},'template':{'metadata':{'labels':{'app':'obserai-agent'}},'spec':{
        'serviceAccountName':'obserai-agent','securityContext':{'runAsUser':10001,'runAsGroup':10001,'fsGroup':10001,'runAsNonRoot':True,'seccompProfile':{'type':'RuntimeDefault'}},
        'containers':[{'name':'agent','image':config.get('agent_image',IMAGE),'imagePullPolicy':'IfNotPresent','command':['python','-u','/code/agent.py'],
           'env':[{'name':'ENVIRONMENT_ID','value':environment['id']},{'name':'HUB_URL','value':hub},{'name':'CLIENT_CERT','value':'/identity/client.crt'},{'name':'CLIENT_KEY','value':'/identity/client.key'},
                  {'name':'PROMETHEUS_URL','value':config.get('prometheus_url','http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090')}],
           'envFrom':[{'secretRef':{'name':'obserai-credentials'}}],
           'resources':{'requests':{'cpu':'20m','memory':'64Mi'},'limits':{'cpu':'300m','memory':'256Mi'}},
           'livenessProbe':{'exec':{'command':['python','/code/agent.py','--healthcheck']},'initialDelaySeconds':120,'periodSeconds':30,'timeoutSeconds':5,'failureThreshold':5},
           'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,'capabilities':{'drop':['ALL']}},
           'volumeMounts':[{'name':'code','mountPath':'/code','readOnly':True},{'name':'code','mountPath':'/certs','readOnly':True},{'name':'identity','mountPath':'/identity','readOnly':True},{'name':'state','mountPath':'/state'}]}],
        'volumes':[{'name':'code','configMap':{'name':'obserai-agent'}},{'name':'identity','secret':{'secretName':'obserai-console-client','defaultMode':288}},{'name':'state','persistentVolumeClaim':{'claimName':'obserai-agent-state'}}]}}})
    return {'apiVersion':'v1','kind':'List','items':result}
