"""Bounded OOM recovery through GitLab and a selective, pinned Argo CD sync.

No Kubernetes workload patch, YAML interpreter, shell, or model-generated values.
Repository routes and original Kustomization objects are installed locally.
"""
import base64, copy, datetime, hashlib, http.client, json, math, os, shutil, ssl, time, urllib.parse, urllib.request
from pathlib import Path
from common import canonical, quantity

MIB=1024**2
TOKEN=Path('/gitops/token')
ARGO_TOKEN=Path('/gitops/argocd-token')

def digest(content):return hashlib.sha256(content.encode()).hexdigest()
def timestamp(value):
    try:return datetime.datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()
    except (ValueError,AttributeError):return 0

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('GitLab redirect rejected')

class GitLab:
    def __init__(self,config):
        self.base=config['api'];self.project=config['project'];self.branch=config['branch']
        if self.base!='https://gitlab.example.com/api/v4' or self.project!='sre/gitops-prod' or self.branch!='main':raise ValueError('repository outside local grant')
    def call(self,path,body=None):
        token=TOKEN.read_text().strip()
        if not token:raise ValueError('GitLab token missing')
        req=urllib.request.Request(self.base+'/projects/'+urllib.parse.quote(self.project,safe='')+path,
            data=canonical(body) if body is not None else None,
            headers={'PRIVATE-TOKEN':token,'Content-Type':'application/json'})
        with urllib.request.build_opener(NoRedirect).open(req,timeout=20) as r:return json.load(r)
    def head(self):return self.call('/repository/commits/'+self.branch)['id']
    def file(self,path,ref):return self.call('/repository/files/'+urllib.parse.quote(path,safe='')+'?'+urllib.parse.urlencode({'ref':ref}))

def repository(config):
    if config.get('transport')=='ssh':
        from git_ssh import GitSSH
        return GitSSH(config)
    return GitLab(config)

def repository_ready(config):
    if config.get('transport')=='ssh':
        return all(Path('/gitops/'+p).is_file() and Path('/gitops/'+p).stat().st_size>0 for p in ('ssh-key','known_hosts')) and bool(shutil.which('git') and shutil.which('ssh'))
    return TOKEN.is_file() and TOKEN.stat().st_size>0

def route_for(c,owner):
    config=c.ceiling.get('memory_gitops',{})
    route=next((r for r in config.get('routes',[]) if r['namespace']==owner['namespace'] and r['uid']==owner['uid'] and r['name']==owner['name']),None)
    if not config.get('enabled') or not route:raise ValueError('未安装该服务的内存授权')
    return config,route

def unmanaged(c,d):
    """Fail closed on declarative managers, controllers, or Argo inventory ownership."""
    meta=d['metadata'];markers={**meta.get('labels',{}),**meta.get('annotations',{})}
    if meta.get('ownerReferences') or any(k.startswith(('argocd.argoproj.io/','fluxcd.io/','kustomize.toolkit.fluxcd.io/','helm.toolkit.fluxcd.io/')) or k=='app.kubernetes.io/instance' or k=='meta.helm.sh/release-name' for k in markers):raise ValueError('检测到声明式管理或控制器归属，禁止直接修改')
    if markers.get('app.kubernetes.io/managed-by','').lower() in ('helm','argocd','flux'):raise ValueError('检测到声明式管理，禁止直接修改')
    for f in meta.get('managedFields',[]):
        if any(x in f.get('manager','').lower() for x in ('argocd','flux','helm','operator')):raise ValueError('检测到声明式管理器，禁止直接修改')
    inventory=c.kube('/apis/argoproj.io/v1alpha1/namespaces/argocd/applications')
    for app in inventory['items']:
        for r in app.get('status',{}).get('resources',[]):
            if r.get('group')=='apps' and r.get('kind')=='Deployment' and r.get('namespace',app.get('spec',{}).get('destination',{}).get('namespace'))==meta['namespace'] and r.get('name')==meta['name']:raise ValueError('Argo CD资源清单包含该服务，禁止直接修改')

def memory_status(c):
    cfg=c.ceiling.get('memory_gitops',{})
    return {'installed':bool(cfg.get('enabled')),'routes':len(cfg.get('routes',[])),
            'credential_ready':bool(repository_ready(cfg) and ARGO_TOKEN.is_file() and ARGO_TOKEN.stat().st_size>0),
            'direct_ready':any(r.get('mode')=='direct' for r in cfg.get('routes',[])),
            'direct_routes':sum(r.get('mode')=='direct' for r in cfg.get('routes',[])),
            'gitops_routes':sum(r.get('mode','gitops')=='gitops' for r in cfg.get('routes',[])),
            'repository_transport':cfg.get('transport','api'),
            'mode':'AI批准及本地检查后：GitOps服务提交配置并定向同步；已授权非GitOps服务直接调整内存',
            'max_step_percent':25,'cooldown_seconds':21600,'max_per_day':1,'verification_seconds':1800}

def observe(c,pods,controllers):
    """Count distinct observed OOM terminations, never treat restartCount as OOM count."""
    now=time.time();history=c.state.setdefault('oom_history',{})
    for pod in pods:
        try:owner=c.owner(pod,controllers);_,route=route_for(c,owner)
        except (ValueError,KeyError):continue
        for cs in pod.get('status',{}).get('containerStatuses',[]):
            if cs['name'] not in route['containers']:continue
            for term in (cs.get('lastState',{}).get('terminated',{}),cs.get('state',{}).get('terminated',{})):
                stamp=timestamp(term.get('finishedAt',''))
                if term.get('reason')!='OOMKilled' or not now-1800<=stamp<=now+10:continue
                key=owner['uid']+'/'+cs['name'];events=history.setdefault(key,{})
                identity=pod['metadata']['uid']+'/'+str(stamp)
                events[identity]=stamp
    for key in list(history):
        history[key]={i:t for i,t in history[key].items() if now-1800<=t<=now+10}
        if not history[key]:del history[key]
    incidents=[]
    for (ns,kind,name),d in controllers.items():
        if kind!='deployments':continue
        owner={'namespace':ns,'name':name,'uid':d['metadata']['uid']}
        try:_,route=route_for(c,owner)
        except ValueError:continue
        for container in route['containers']:
            events=history.get(owner['uid']+'/'+container,{})
            if len(events)>=2:incidents.append({'kind':'Memory','namespace':ns,'name':name,'uid':owner['uid'],
                'container':container,'reason':'30分钟内至少两次独立 OOMKilled','oom_count':len(events),'oom_latest':max(events.values()),'opt_in':True})
    return incidents

def prom(c,query):
    base=os.getenv('PROMETHEUS_URL','http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090').rstrip('/')
    response=c.request(base+'/api/v1/query?'+urllib.parse.urlencode({'query':query}))
    if response.get('status')!='success':raise ValueError('内存指标查询失败')
    rows=response['data']['result']
    if not rows or any(time.time()-float(r['value'][0])>120 for r in rows):raise ValueError('内存指标缺失或过期')
    return rows

def plan(c,i,raw):
    d=raw['controllers'].get((i['namespace'],'deployments',i['name']))
    if not d or d['metadata']['uid']!=i['uid']:raise ValueError('Deployment 身份变化')
    cfg,route=route_for(c,{'namespace':i['namespace'],'name':i['name'],'uid':i['uid']})
    mode=route.get('mode','gitops')
    if mode not in ('direct','gitops'):raise ValueError('未知内存调整模式')
    if mode=='direct':unmanaged(c,d)
    elif not repository_ready(cfg) or not ARGO_TOKEN.is_file() or not ARGO_TOKEN.read_text().strip():raise ValueError('等待配置仓库写入及 Argo CD 同步凭据；未执行内存调整')
    spec=d['spec']
    from agent import stateless
    if not stateless(spec['template']['spec']) or spec.get('paused') or spec.get('replicas',1)<1:raise ValueError('仅支持运行中的无持久存储 Deployment')
    if i['container'] not in route['containers'] or i['oom_latest']<time.time()-1800:raise ValueError('OOM证据已过期或容器未授权')
    unavailable=spec.get('strategy',{}).get('rollingUpdate',{}).get('maxUnavailable','25%')
    unavailable=math.floor(spec.get('replicas',1)*int(unavailable[:-1])/100) if isinstance(unavailable,str) and unavailable.endswith('%') else int(unavailable)
    if spec.get('strategy',{}).get('type','RollingUpdate')!='RollingUpdate' or unavailable!=0:raise ValueError('需要滚动时不可用副本数为0以保留可用副本')
    container=next(x for x in spec['template']['spec']['containers'] if x['name']==i['container'])
    if any('java' in str(x).lower() or '-xmx' in str(x).lower() or 'maxrampercentage' in str(x).lower() for x in [container.get('image',''),container.get('command',[]),container.get('args',[]),container.get('env',[])]):raise ValueError('JVM 服务需要单独检查堆及堆外预算，暂不自动调整')
    old=container.get('resources',{});limit=quantity(old.get('limits',{}).get('memory','0'));request=quantity(old.get('requests',{}).get('memory','0'))
    cap=route['containers'][i['container']]['max_bytes']
    target=math.ceil(limit*1.25/MIB)*MIB
    if limit<=0 or target>cap or target>4*1024**3:raise ValueError('超过初始内存两倍或4Gi的安装上限，停止自动增长')
    owned=[]
    for p in raw['pods']:
        try:o=c.owner(p,raw['controllers'])
        except ValueError:continue
        if o['uid']==i['uid'] and not p['metadata'].get('deletionTimestamp'):owned.append(p)
    nodes={p.get('spec',{}).get('nodeName') for p in owned}
    if len(nodes)!=1 or None in nodes or len(owned)!=spec.get('replicas',1):raise ValueError('仅支持稳定、同节点副本；滚动或跨节点时暂缓')
    node=next(iter(nodes));esc=lambda s:json.dumps(s)
    selector='namespace='+esc(i['namespace'])+',container='+esc(i['container'])+',pod=~'+esc(i['name']+'-.*')
    peak_rows=prom(c,'max(max_over_time(container_memory_working_set_bytes{'+selector+'}[30m]))')
    fresh=prom(c,'max(time()-timestamp(container_memory_working_set_bytes{'+selector+'}))')
    if float(fresh[0]['value'][1])>120:raise ValueError('容器内存指标过期')
    peak=float(peak_rows[0]['value'][1]);slope=float(prom(c,'max(deriv(container_memory_working_set_bytes{'+selector+'}[15m]))')[0]['value'][1])
    if not math.isfinite(peak) or peak<limit*0.7 or not math.isfinite(slope) or slope*1800>limit*0.25:raise ValueError('峰值证据不足或内存持续增长疑似泄漏，停止自动加内存')
    target_request=max(request,math.ceil(limit*0.8/MIB)*MIB)
    node_obj=c.kube('/api/v1/nodes/'+node);usage=c.kube('/apis/metrics.k8s.io/v1beta1/nodes/'+node)
    if time.time()-timestamp(usage['timestamp'])>120:raise ValueError('节点内存指标已过期')
    alloc=quantity(node_obj['status']['allocatable']['memory']);used=quantity(usage['usage']['memory'])
    requested=float(prom(c,'sum(kube_pod_container_resource_requests{resource="memory",node='+esc(node)+'})')[0]['value'][1])
    replicas=spec.get('replicas',1);surge=spec.get('strategy',{}).get('rollingUpdate',{}).get('maxSurge','25%')
    surge=math.ceil(replicas*int(surge[:-1])/100) if isinstance(surge,str) and surge.endswith('%') else int(surge)
    if surge<1 or surge>replicas:raise ValueError('不支持的滚动额外副本预算')
    extra=(target-limit)*replicas+target*surge
    reserve=max(2*1024**3,alloc*0.2)
    if alloc-max(used,requested)-extra<reserve:raise ValueError('节点不足以保留20%内存余量及滚动额外副本，禁止调整')
    result={'mode':mode,'container':i['container'],'limit':str(target//MIB)+'Mi','request':str(target_request//MIB)+'Mi',
        'old_resources':copy.deepcopy(old),'generation':d['metadata']['generation'],'git_head':'','app_uid':'',
        'oom_latest':i['oom_latest'],'peak_bytes':peak,'growth_bytes_per_second':slope,'node':node,'node_available_bytes':alloc-max(used,requested),'rollout_extra_bytes':extra}
    if mode=='direct':return result
    app=c.kube('/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/'+route['app'])
    source=app['spec'].get('source',{})
    if app['metadata']['uid']!=route['app_uid'] or any(source.get(k)!=route[k] for k in ('repoURL','path','targetRevision')) or app['spec']['destination'].get('namespace')!=i['namespace'] or app['spec'].get('sources'):raise ValueError('Argo CD 来源或应用身份变化')
    if app.get('operation') or app.get('status',{}).get('operationState',{}).get('phase')=='Running' or app.get('status',{}).get('sync',{}).get('status')!='Synced' or app.get('status',{}).get('health',{}).get('status') not in ('Healthy','Degraded'):raise ValueError('Argo CD已有变更或正在同步，暂缓调整')
    git=repository(cfg);head=git.head()
    if app['status']['sync'].get('revision')!=head:raise ValueError('Argo CD尚未确认仓库最新版本，等待刷新')
    result.update(git_head=head,app_uid=route['app_uid'])
    return result

def key(i):return 'Memory/'+i['namespace']+'/'+i['uid']
def budget(c,i):
    records=[a for a in c.state['actions'].values() if a['key']==key(i) and time.time()-a['ts']<7*86400]
    if any(a['status']=='pending' for a in c.state['actions'].values()):raise ValueError('已有恢复动作正在验证')
    if any(a['status'] in ('failed','blocked') for a in records):raise ValueError('内存恢复失败，熔断7天，请人工排查')
    if records and time.time()-max(a['ts'] for a in records)<86400:raise ValueError('内存调整每工作负载24小时最多一次')
    if len(records)>=2:raise ValueError('7天最多两次内存调整，停止反复扩容')

def stable_target(p):
    # Dynamic metric values are evidence, not part of action identity.
    return {**{k:p[k] for k in ('container','limit','request','old_resources','generation','git_head','app_uid','oom_latest')},'mode':p.get('mode','gitops')}

def direct_patch(c,i,p,dry_run=False):
    _,route=route_for(c,{'namespace':i['namespace'],'name':i['name'],'uid':i['uid']})
    if route.get('mode')!='direct' or p.get('mode')!='direct':raise ValueError('未安装直接调整授权')
    path='/apis/apps/v1/namespaces/'+i['namespace']+'/deployments/'+i['name']
    d=c.kube(path);unmanaged(c,d)
    from agent import stateless
    if d['metadata']['uid']!=i['uid'] or d['metadata']['generation']!=p['generation'] or not stateless(d['spec']['template']['spec']):raise ValueError('工作负载身份、版本或存储变化')
    containers=d['spec']['template']['spec']['containers'];index=next(j for j,x in enumerate(containers) if x['name']==p['container'])
    resources=containers[index].get('resources',{})
    if resources!=p['old_resources'] or p['container'] not in route['containers']:raise ValueError('资源配置或授权变化')
    # Recompute fixed values even after AI approval; never accept model-provided targets.
    limit=quantity(resources.get('limits',{}).get('memory','0'))
    target=math.ceil(limit*1.25/MIB)*MIB;request=max(quantity(resources.get('requests',{}).get('memory','0')),math.ceil(limit*0.8/MIB)*MIB)
    if limit<=0 or target>min(route['containers'][p['container']]['max_bytes'],4*1024**3) or quantity(p['limit'])!=target or quantity(p['request'])!=request:raise ValueError('目标超出固定内存授权')
    base='/spec/template/spec/containers/'+str(index)
    patch=[{'op':'test','path':'/metadata/uid','value':i['uid']},{'op':'test','path':'/metadata/resourceVersion','value':d['metadata']['resourceVersion']},{'op':'test','path':'/metadata/generation','value':p['generation']},{'op':'test','path':base+'/name','value':p['container']},{'op':'test','path':base+'/resources','value':resources}]
    patch.append({'op':'replace','path':base+'/resources/limits/memory','value':p['limit']})
    if 'requests' not in resources:patch.append({'op':'add','path':base+'/resources/requests','value':{'memory':p['request']}})
    else:patch.append({'op':'add','path':base+'/resources/requests/memory','value':p['request']})
    return c.kube(path+('?dryRun=All' if dry_run else ''),'PATCH',patch,patch=True)

def commit(c,i,p):
    cfg,route=route_for(c,{'namespace':i['namespace'],'name':i['name'],'uid':i['uid']});git=repository(cfg)
    if git.head()!=p['git_head']:raise ValueError('仓库版本变化，重新评估')
    path=route['path']+'/kustomization.yaml';file=git.file(path,p['git_head']);content=base64.b64decode(file['content']).decode()
    if digest(content)==route['kustomization_sha256']:k=copy.deepcopy(route['kustomization'])
    else:
        k=json.loads(content)
        baseline=copy.deepcopy(k);baseline.pop('patches',None)
        original=copy.deepcopy(route['kustomization']);original.pop('patches',None)
        if baseline!=original:raise ValueError('Kustomization发生其他变化，需要重新安装映射')
        extras=k.get('patches',[])[len(route['kustomization'].get('patches',[])):]
        if k.get('patches',[])[:len(route['kustomization'].get('patches',[]))]!=route['kustomization'].get('patches',[]) or any(not isinstance(e,dict) or set(e)!={'path'} or not e['path'].startswith('obserai-memory-') or '/' in e['path'] for e in extras):raise ValueError('未知补丁来源')
    patchname='obserai-memory-'+i['name']+'.json';patchpath=route['path']+'/'+patchname
    entry={'path':patchname}
    if entry not in k.setdefault('patches',[]):k['patches'].append(entry)
    resources=copy.deepcopy(p['old_resources']);resources.setdefault('limits',{})['memory']=p['limit'];resources.setdefault('requests',{})['memory']=p['request']
    patch={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':i['name'],'namespace':i['namespace']},'spec':{'template':{'spec':{'containers':[{'name':i['container'],'resources':resources}]}}}}
    actions=[{'action':'update','file_path':path,'content':json.dumps(k,ensure_ascii=False,indent=2)+'\n','last_commit_id':file['last_commit_id']}]
    if entry in route['kustomization'].get('patches',[]):raise ValueError('补丁名称与原配置冲突')
    # Presence is determined from the verified Kustomization, avoiding a broad 404 fallback.
    exists=digest(content)!=route['kustomization_sha256'] and entry in json.loads(content).get('patches',[])
    action={'action':'update' if exists else 'create','file_path':patchpath,'content':json.dumps(patch,ensure_ascii=False,indent=2)+'\n'}
    if exists:
        previous_file=git.file(patchpath,p['git_head']);action['last_commit_id']=previous_file['last_commit_id']
        previous=json.loads(base64.b64decode(previous_file['content']))
        if previous.get('metadata')!=patch['metadata'] or previous.get('kind')!='Deployment':raise ValueError('既有内存补丁身份变化')
        previous_containers=previous['spec']['template']['spec']['containers']
        for item in previous_containers:
            if set(item)!={'name','resources'} or item['name'] not in route['containers']:raise ValueError('既有内存补丁包含未知容器或字段')
        patch['spec']['template']['spec']['containers']=[x for x in previous_containers if x['name']!=i['container']]+patch['spec']['template']['spec']['containers']
        action['content']=json.dumps(patch,ensure_ascii=False,indent=2)+'\n'
    actions.append(action)
    result=git.call('/repository/commits',{'branch':cfg['branch'],'commit_message':'ObserAI: bounded OOM recovery '+i['namespace']+'/'+i['name'],'actions':actions})
    if result.get('parent_ids')!=[p['git_head']]:raise ValueError('提交期间仓库变化，已保留提交但禁止同步，请人工检查')
    return result['id']

def argo_sync(config,app,body):
    # Pin the cluster server certificate BEFORE sending the restricted account token.
    connection=http.client.HTTPSConnection('argocd-server.argocd.svc.cluster.local',443,timeout=20,context=ssl._create_unverified_context())
    try:
        connection.connect()
        fingerprint=hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        if fingerprint!=config['argocd_cert_sha256']:raise ValueError('Argo CD TLS certificate changed; renew local pin')
        connection.request('POST','/api/v1/applications/'+urllib.parse.quote(app,safe='')+'/sync',body=canonical(body),headers={'Authorization':'Bearer '+ARGO_TOKEN.read_text().strip(),'Content-Type':'application/json'})
        response=connection.getresponse();data=response.read()
        if response.status!=200:raise ValueError('Argo CD refused selective sync: HTTP '+str(response.status))
        return json.loads(data)
    finally:connection.close()

def sync(c,i,p,revision):
    cfg,route=route_for(c,{'namespace':i['namespace'],'name':i['name'],'uid':i['uid']})
    path='/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/'+route['app'];app=c.kube(path)
    if app['metadata']['uid']!=p['app_uid'] or app.get('operation') or app.get('status',{}).get('operationState',{}).get('phase')=='Running' or any(app['spec'].get('source',{}).get(k)!=route[k] for k in ('repoURL','path','targetRevision')) or app['spec'].get('destination',{}).get('namespace')!=i['namespace']:raise ValueError('应用变化或已有操作，禁止同步')
    if not app['spec'].get('project','default')=='default':raise ValueError('Argo CD project changed')
    return argo_sync(cfg,route['app'],{'revision':revision,'prune':False,'resources':[{'group':'apps','kind':'Deployment','name':i['name'],'namespace':i['namespace']}]})

def verify(c,a,observations,raw):
    d=raw['controllers'].get((a['namespace'],'deployments',a['name']));p=a['memory_plan']
    if not d or d['metadata']['uid']!=a['resource_uid']:a.pop('stable_since',None);return False
    spec=d['spec'];status=d.get('status',{});replicas=spec.get('replicas',1)
    container=next((x for x in spec['template']['spec']['containers'] if x['name']==p['container']),{})
    if quantity(container.get('resources',{}).get('limits',{}).get('memory','0'))!=quantity(p['limit']) or quantity(container.get('resources',{}).get('requests',{}).get('memory','0'))!=quantity(p['request']):a.pop('stable_since',None);return False
    if status.get('observedGeneration',0)<d['metadata']['generation'] or status.get('updatedReplicas',0)!=replicas or status.get('availableReplicas',0)!=replicas or status.get('replicas',0)!=replicas:a.pop('stable_since',None);return False
    _,route=route_for(c,{'namespace':a['namespace'],'name':a['name'],'uid':a['resource_uid']})
    if p.get('mode','gitops')!=route.get('mode','gitops'):raise ValueError('验证期间授权模式变化')
    if p.get('mode','gitops')=='direct':unmanaged(c,d)
    else:
        app=c.kube('/apis/argoproj.io/v1alpha1/namespaces/argocd/applications/'+route['app'])
        operation=app.get('status',{}).get('operationState',{})
        if app['metadata']['uid']!=p['app_uid'] or operation.get('phase')!='Succeeded' or operation.get('syncResult',{}).get('revision')!=a.get('git_commit'):a.pop('stable_since',None);return False
    # A healthy rollout alone is not proof that OOM has stopped: observe for 15 min.
    a.setdefault('stable_since',time.time())
    owned_count=0
    for pod in raw['pods']:
        try:o=c.owner(pod,raw['controllers'])
        except ValueError:continue
        if o['uid']!=a['resource_uid']:continue
        if pod['metadata'].get('deletionTimestamp'):a.pop('stable_since',None);return False
        owned_count+=1
        if not c.pod_summary(pod)['ready']:a.pop('stable_since',None);return False
        for cs in pod.get('status',{}).get('containerStatuses',[]):
            term=cs.get('lastState',{}).get('terminated',{})
            if cs['name']==p['container'] and term.get('reason')=='OOMKilled' and timestamp(term.get('finishedAt',''))>a['ts']:a.pop('stable_since',None);return False
    if owned_count!=replicas or any(t>a['ts'] for t in c.state.get('oom_history',{}).get(a['resource_uid']+'/'+p['container'],{}).values()):a.pop('stable_since',None);return False
    return time.time()-a['stable_since']>=900
