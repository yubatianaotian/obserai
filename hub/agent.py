"""Private-cluster observer and bounded remediation controller. No shell or model execution."""
import copy, json, math, os, re, ssl, sys, time, uuid, urllib.error, urllib.parse, urllib.request
from pathlib import Path
from common import VERSION, canonical, check_envelope, effective_policy, pvc_target, quantity
import hashlib
import memory_gitops

STATE_PATH=Path(os.getenv('STATE_PATH','/state/state.json'))
KUBE=os.getenv('KUBERNETES_URL','https://kubernetes.default.svc')
ENV=os.getenv('ENVIRONMENT_ID','prod-cluster')
NS='obserai-sandbox'

SIDECAR_CONTAINERS = frozenset({
    'daprd', 'istio-proxy', 'istio-init', 'envoy', 'linkerd-proxy',
    'vault-agent', 'fluent-bit', 'fluentd', 'filebeat', 'logtail',
    'otel-collector', 'jaeger-agent', 'cloud-sql-proxy', 'sql-proxy',
    'aws-xray-daemon', 'datadog-agent',
})
MIN_POD_STARTUP_GRACE = 30
MAX_POD_STARTUP_GRACE = 300


def _probe_budget_seconds(probe):
    if not isinstance(probe, dict):
        return 0
    initial = int(probe.get('initialDelaySeconds') or 0)
    period = int(probe.get('periodSeconds') or 10)
    threshold = int(probe.get('failureThreshold') or 3)
    return max(0, initial) + max(1, period) * max(1, threshold)


def pod_in_startup_grace(pod, reason, restarts, now=None):
    if reason != 'ProbeNotReady' or int(restarts or 0) > 0:
        return False
    now = time.time() if now is None else float(now)
    statuses = pod.get('status', {}).get('containerStatuses', [])
    start_ts = 0.0
    for cs in statuses:
        if cs.get('lastState', {}).get('terminated') or cs.get('state', {}).get('terminated'):
            return False
        if cs.get('state', {}).get('waiting', {}).get('reason'):
            return False
        if cs.get('ready'):
            continue
        if cs.get('started') is False:
            return True
        started_at = cs.get('state', {}).get('running', {}).get('startedAt')
        if started_at:
            ts = memory_gitops.timestamp(started_at)
            if ts > start_ts:
                start_ts = ts
    if start_ts <= 0:
        raw_ts = pod.get('status', {}).get('startTime') or pod.get('metadata', {}).get('creationTimestamp')
        if raw_ts:
            start_ts = memory_gitops.timestamp(raw_ts)
    if start_ts <= 0:
        return False
    max_sec = 0
    for ctr in pod.get('spec', {}).get('containers', []):
        sec = _probe_budget_seconds(ctr.get('startupProbe')) + _probe_budget_seconds(ctr.get('readinessProbe'))
        if sec > max_sec:
            max_sec = sec
    grace = min(MAX_POD_STARTUP_GRACE, max(MIN_POD_STARTUP_GRACE, max_sec))
    return max(0.0, now - start_ts) < grace


def select_diagnostic_container(pod):
    statuses = pod.get('status', {}).get('containerStatuses', [])
    if not statuses:
        return None
    best = None
    best_score = -1
    for cs in statuses:
        score = 0
        if not cs.get('ready', False):
            score += 100
        if str(cs.get('name', '')).strip().lower() not in SIDECAR_CONTAINERS:
            score += 20
        waiting_reason = cs.get('state', {}).get('waiting', {}).get('reason')
        cur_ec = cs.get('state', {}).get('terminated', {}).get('exitCode')
        last_ec = cs.get('lastState', {}).get('terminated', {}).get('exitCode')
        if waiting_reason or (cur_ec is not None and cur_ec != 0) or (last_ec is not None and last_ec != 0):
            score += 10
        if int(cs.get('restartCount', 0) or 0) > 0:
            score += 5
        if score > best_score:
            best_score = score
            best = cs
    return best


def stateless(spec):
    for volume in spec.get('volumes',[]):
        kinds=set(volume)-{'name'}
        if kinds=={'hostPath'} and volume['hostPath'].get('path') in ('/etc/localtime','/etc/timezone'):continue
        if not kinds<= {'configMap','secret','projected','emptyDir','downwardAPI'}:return False
    return True

def redact(value):
    text=re.sub(r'(?i)(password|token|secret|api[_-]?key|authorization)(\s*[:=]\s*)[^\s,;]+',r'\1\2[REDACTED]',str(value))
    return re.sub(r'(?i)Bearer\s+[\w.~-]+','Bearer [REDACTED]',text)[:600]

def redact_log(value, limit=3500):
    text=re.sub(r'(?i)(password|passwd|pwd|token|secret|api[_-]?key|authorization|access[_-]?key)(\s*[:=]\s*)[^\s,;"\']+?',r'\1\2[REDACTED]',str(value or ''))
    text=re.sub(r'(?i)Bearer\s+[\w.~-]+','Bearer [REDACTED]',text)
    return text[-limit:] if len(text)>limit else text

class Controller:
    def __init__(self):
        self.token=os.environ['AGENT_TOKEN'];self.hub=os.environ['HUB_URL'].rstrip('/')
        self.ceiling=json.loads(Path('/code/local-policy.json').read_text())
        self.kctx=ssl.create_default_context(cafile='/var/run/secrets/kubernetes.io/serviceaccount/ca.crt')
        self.hctx=ssl.create_default_context()
        self.hctx.load_verify_locations(cafile='/certs/server.crt')
        self.hctx.load_cert_chain(os.environ['CLIENT_CERT'],os.environ['CLIENT_KEY'])
        self.state={'actions':{},'first_seen':{},'audit':[],'done':{},'revision':0,'last_cycle':0,'oom_history':{}}
        if STATE_PATH.exists():
            old=json.loads(STATE_PATH.read_text())
            for key in self.state:
                if key in old:self.state[key]=old[key]
            if not isinstance(self.state['done'],dict):self.state['done']={k:time.time() for k in self.state['done']}
        self.acks=[];self.policy=None;self.policy_until=0;self.ai_decisions={};self.ai_required=False

    def save(self):
        STATE_PATH.parent.mkdir(parents=True,exist_ok=True)
        temp=STATE_PATH.with_suffix('.tmp');temp.write_text(json.dumps(self.state,ensure_ascii=False));temp.chmod(0o600);temp.replace(STATE_PATH)

    def emit(self,action,target,status,detail,resource_uid=None,before=None,after=None):
        self.state['audit'].append({'id':str(uuid.uuid4()),'ts':time.time(),'action':action,'target':target,'status':status,'detail':redact(detail),'resource_uid':resource_uid,'before':before,'after':after})
        self.state['audit']=self.state['audit'][-1000:];self.save()

    def request(self,url,method='GET',body=None,token=None,context=None,content_type='application/json'):
        headers={'Accept':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        if body is not None:headers['Content-Type']=content_type
        req=urllib.request.Request(url,method=method,headers=headers,data=json.dumps(body).encode() if body is not None else None)
        with urllib.request.urlopen(req,timeout=10,context=context) as response:
            raw=response.read()
            return json.loads(raw) if raw[:1] in (b'{',b'[') else raw.decode()

    def kube(self,path,method='GET',body=None,patch=False):
        token=Path('/var/run/secrets/kubernetes.io/serviceaccount/token').read_text().strip()
        return self.request(KUBE+path,method,body,token,self.kctx,'application/json-patch+json' if patch else 'application/json')

    def listing(self,path):
        result=[];continuation=''
        for _ in range(20):
            params={'limit':500}
            if continuation:params['continue']=continuation
            data=self.kube(path+'?'+urllib.parse.urlencode(params));result.extend(data.get('items',[]))
            continuation=data.get('metadata',{}).get('continue','')
            if not continuation:return result
        raise RuntimeError('列表分页超过安全上限，禁止基于不完整观测执行')

    def demo(self,pods,action=None):
        if not self.ceiling.get('demo'):raise ValueError('此环境不启用演示')
        targets=[p for p in pods if p['metadata']['namespace']==NS and p['metadata'].get('labels',{}).get('app')=='obserai-fixture' and p['metadata'].get('labels',{}).get('obserai.io/auto')=='true' and not p['metadata'].get('deletionTimestamp') and p.get('status',{}).get('podIP')]
        if not targets:raise ValueError('演示Pod不可用')
        pod=targets[0]
        return self.request('http://'+pod['status']['podIP']+':8080/'+(action or 'usage'),'POST' if action else 'GET',{} if action else None,os.environ.get('FIXTURE_TOKEN',''))

    def metrics(self):
        base=os.getenv('PROMETHEUS_URL','http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090').rstrip('/')
        result={}
        for name,query in [('used','max by(namespace,persistentvolumeclaim) (kubelet_volume_stats_used_bytes)'),('capacity','max by(namespace,persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes)'),('age','max by(namespace,persistentvolumeclaim) (time() - timestamp(kubelet_volume_stats_used_bytes))')]:
            response=self.request(base+'/api/v1/query?'+urllib.parse.urlencode({'query':query}))
            if response.get('status')!='success':raise RuntimeError('Prometheus查询失败')
            for row in response.get('data',{}).get('result',[]):
                m=row['metric'];namespace=m.get('namespace');pvc=m.get('persistentvolumeclaim')
                if namespace not in self.ceiling['observe_namespaces'] or not pvc:continue
                value=float(row['value'][1])
                if not math.isfinite(value) or value<0:continue
                result.setdefault((namespace,pvc),{})[name]=value
        return result

    def node_disk_metrics(self, ip_to_node=None):
        base=os.getenv('PROMETHEUS_URL','http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090').rstrip('/')
        ip_map=ip_to_node or {}
        fs_filter='fstype!~"tmpfs|overlay|squashfs|proc|sysfs|ramfs|devtmpfs|nsfs|autofs|tracefs|cgroup.*|fuse.*",mountpoint!~"/proc(/.*)?|/sys(/.*)?|/dev(/.*)?|/run(/.*)?|/snap(/.*)?|/boot(/.*)?|/etc/(hosts|hostname|resolv.conf)|/var/lib/kubelet/(pods|plugins)(/.*)?|/var/lib/docker/(overlay2|containers)(/.*)?"'
        queries=[
            ('avail',f'min by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_avail_bytes{{{fs_filter}}})'),
            ('size',f'max by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_size_bytes{{{fs_filter}}})'),
            ('age',f'max by(instance,node,nodename,device,mountpoint,fstype) (time() - timestamp(node_filesystem_avail_bytes{{{fs_filter}}}))'),
            ('files_free',f'min by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_files_free{{{fs_filter}}})'),
            ('files',f'max by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_files{{{fs_filter}}})'),
        ]
        raw_map={}
        for name,query in queries:
            response=self.request(base+'/api/v1/query?'+urllib.parse.urlencode({'query':query}))
            if response.get('status')!='success':raise RuntimeError('Prometheus节点磁盘查询失败')
            for row in response.get('data',{}).get('result',[]):
                m=row.get('metric',{})
                mp=m.get('mountpoint','')
                if not mp:continue
                inst=m.get('instance','')
                host_ip=inst.split(':')[0] if inst else ''
                node_name=m.get('node') or ip_map.get(host_ip) or m.get('nodename') or host_ip or 'unknown'
                value=float(row['value'][1])
                if not math.isfinite(value) or value<0:continue
                entry=raw_map.setdefault((node_name,mp),{'node':node_name,'instance':inst,'mountpoint':mp,'device':m.get('device',''),'fstype':m.get('fstype','')})
                entry[name]=value
        disks=[]
        for entry in raw_map.values():
            size=entry.get('size',0)
            if size<=0 or 'avail' not in entry:continue
            used=max(0.0,size-entry['avail'])
            pct=round(used/size*100.0,2)
            inode_pct=None
            files=entry.get('files',0)
            if files>0 and 'files_free' in entry:
                inode_pct=round(max(0.0,files-entry['files_free'])/files*100.0,2)
            age=entry.get('age',1e9)
            disks.append({
                'node':entry['node'],
                'instance':entry['instance'],
                'mountpoint':entry['mountpoint'],
                'device':entry['device'],
                'fstype':entry['fstype'],
                'is_data_disk':entry['mountpoint']!='/',
                'used':int(used),
                'avail':int(entry['avail']),
                'capacity':int(size),
                'percent':pct,
                'inode_percent':inode_pct,
                'age':round(age,1) if math.isfinite(age) else None,
                'fresh':age<120,
            })
        disks.sort(key=lambda d:(d['percent'],d.get('inode_percent') or 0),reverse=True)
        return disks

    def kubelet_summary_metrics(self, nodes):
        pvc_metrics={};disks=[]
        for n in nodes:
            nname=n.get('name')
            if not nname:continue
            summary=self.kube('/api/v1/nodes/'+urllib.parse.quote(nname)+'/proxy/stats/summary')
            ninfo=summary.get('node',{})
            seen_caps=set()
            def add_fs(fs, mp, is_data):
                cap=int(fs.get('capacityBytes') or 0)
                avail=fs.get('availableBytes')
                if cap<=0 or avail is None:return
                avail=int(avail);used=max(0,cap-avail)
                pct=round(used/cap*100.0,2)
                inodes=int(fs.get('inodes') or 0);ifree=fs.get('inodesFree')
                ipct=round(max(0,inodes-int(ifree))/inodes*100.0,2) if inodes>0 and ifree is not None else None
                disks.append({
                    'node':nname,'instance':n.get('ip',''),'mountpoint':mp,'device':'kubelet-summary','fstype':'kubelet',
                    'is_data_disk':is_data,'used':used,'avail':avail,'capacity':cap,'percent':pct,'inode_percent':ipct,'age':0.0,'fresh':True,
                })
                seen_caps.add(cap)
            if isinstance(ninfo.get('fs'),dict):add_fs(ninfo['fs'],'/',False)
            imgfs=ninfo.get('runtime',{}).get('imageFs')
            if isinstance(imgfs,dict) and int(imgfs.get('capacityBytes') or 0) not in seen_caps:
                add_fs(imgfs,'/var/lib/containerd (imagefs)',True)
            data_idx=0
            for pod in summary.get('pods',[]):
                for vol in pod.get('volume',[]):
                    ref=vol.get('pvcRef') or {}
                    pns,pname=ref.get('namespace'),ref.get('name')
                    cap=int(vol.get('capacityBytes') or 0);avail=vol.get('availableBytes')
                    if pns and pname and cap>0 and avail is not None:
                        used=max(0,cap-int(avail))
                        if pns in self.ceiling['observe_namespaces']:
                            pvc_metrics[(pns,pname)]={'used':float(used),'capacity':float(cap),'age':0.0}
                    if pns and pname and cap>0 and avail is not None and cap not in seen_caps:
                        data_idx+=1
                        add_fs(vol,'/data' if data_idx==1 else f'/data-{data_idx}',True)
        disks.sort(key=lambda d:(d['percent'],d.get('inode_percent') or 0),reverse=True)
        return pvc_metrics,disks

    def pod_diagnostics(self, pod):
        meta=pod.get('metadata',{})
        ns=meta.get('namespace','');name=meta.get('name','')
        target_cs=select_diagnostic_container(pod)
        if not target_cs:return {}
        cname=target_cs.get('name','')
        last_term=target_cs.get('lastState',{}).get('terminated',{})
        cur_term=target_cs.get('state',{}).get('terminated',{})
        term=last_term or cur_term or {}
        info={
            'container':cname,
            'exit_code':term.get('exitCode'),
            'term_reason':term.get('reason',''),
            'term_message':redact(term.get('message','')) if term.get('message') else '',
            'log_source':'',
            'log_excerpt':'',
        }
        # Fetch previous crash logs first if container has restarted, else current container logs
        restarts=int(target_cs.get('restartCount',0) or 0)
        attempts=[('previous', True), ('current', False)] if restarts>0 else [('current', False)]
        for label, prev in attempts:
            try:
                q={'tailLines':45,'limitBytes':8192}
                if cname:q['container']=cname
                if prev:q['previous']='true'
                path='/api/v1/namespaces/'+urllib.parse.quote(ns)+'/pods/'+urllib.parse.quote(name)+'/log?'+urllib.parse.urlencode(q)
                raw=self.kube(path)
                txt=raw if isinstance(raw,str) else json.dumps(raw,ensure_ascii=False)
                if txt and txt.strip():
                    info['log_source']=label
                    info['log_excerpt']=redact_log(txt.strip(), 3500)
                    break
            except Exception:
                continue
        return info

    @staticmethod
    def pod_summary(pod):
        cs=pod.get('status',{}).get('containerStatuses',[])
        return {'namespace':pod['metadata']['namespace'],'name':pod['metadata']['name'],'uid':pod['metadata']['uid'],
                'phase':pod.get('status',{}).get('phase'),'ready':bool(cs) and all(s.get('ready',False) for s in cs) and not pod['metadata'].get('deletionTimestamp') and any(c.get('type')=='Ready' and c.get('status')=='True' for c in pod.get('status',{}).get('conditions',[])),
                'restarts':sum(s.get('restartCount',0) for s in cs),'opt_in':pod['metadata'].get('labels',{}).get('obserai.io/auto')=='true'}

    def collect(self):
        pods=[];pvcs=[];events=[];errors=[];controllers={};scs={}
        for namespace in self.ceiling['observe_namespaces']:
            try:
                pods.extend(self.listing('/api/v1/namespaces/'+namespace+'/pods'))
                pvcs.extend(self.listing('/api/v1/namespaces/'+namespace+'/persistentvolumeclaims'))
                raw_events=self.listing('/api/v1/namespaces/'+namespace+'/events')
                raw_events.sort(key=lambda e:e.get('lastTimestamp') or (e.get('series') or {}).get('lastObservedTime') or e.get('eventTime') or e.get('metadata',{}).get('creationTimestamp',''),reverse=True)
                events.extend({'namespace':namespace,'reason':e.get('reason'),'object':e.get('involvedObject',{}).get('name'),'message':redact(e.get('message','')),'last_seen':e.get('lastTimestamp') or (e.get('series') or {}).get('lastObservedTime') or e.get('eventTime') or e.get('metadata',{}).get('creationTimestamp')} for e in raw_events if e.get('type')=='Warning')
            except Exception as exc:errors.append({'source':namespace,'error':redact(exc)})
            try:
                # This is read-only; controller UID binds recovery verification to the actual owner.
                for kind in ('replicasets','deployments'):
                    for obj in self.listing('/apis/apps/v1/namespaces/'+namespace+'/'+kind):controllers[(namespace,kind,obj['metadata']['name'])]=obj
            except Exception as exc:errors.append({'source':namespace+'-controllers','error':redact(exc)})
        try:scs={s['metadata']['name']:s for s in self.listing('/apis/storage.k8s.io/v1/storageclasses')}
        except Exception as exc:errors.append({'source':'storageclasses','error':redact(exc)})
        nodes=[];ip_to_node={}
        try:
            for n in self.listing('/api/v1/nodes'):
                nname=n['metadata']['name']
                addrs={a.get('type'):a.get('address') for a in n.get('status',{}).get('addresses',[])}
                nip=addrs.get('InternalIP','')
                if nip:ip_to_node[nip]=nname
                if addrs.get('Hostname'):ip_to_node[addrs['Hostname']]=nname
                conds={c.get('type'):c.get('status') for c in n.get('status',{}).get('conditions',[])}
                nodes.append({
                    'name':nname,'ip':nip,'ready':conds.get('Ready')=='True',
                    'unschedulable':bool(n.get('spec',{}).get('unschedulable')),
                    'disk_pressure':conds.get('DiskPressure')=='True',
                    'memory_pressure':conds.get('MemoryPressure')=='True',
                    'pid_pressure':conds.get('PIDPressure')=='True',
                })
        except Exception as exc:errors.append({'source':'nodes','error':redact(exc)})
        prom_url=os.getenv('PROMETHEUS_URL','http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090').strip()
        if prom_url:
            try:metrics=self.metrics()
            except Exception as exc:metrics={};errors.append({'source':'prometheus-pvc','error':redact(exc)})
            try:node_disks=self.node_disk_metrics(ip_to_node)
            except Exception as exc:node_disks=[];errors.append({'source':'prometheus-node-disk','error':redact(exc)})
        else:
            try:metrics,node_disks=self.kubelet_summary_metrics(nodes)
            except Exception as exc:metrics={};node_disks=[];errors.append({'source':'kubelet-summary','error':redact(exc)})
        summaries=[{**self.pod_summary(p),'opt_in':self.authorized(p,controllers)} for p in pods if not p['metadata'].get('deletionTimestamp')]
        incidents=[];inventory=[];volumes=[]
        for pod,summary in [(p,self.pod_summary(p)) for p in pods if not p['metadata'].get('deletionTimestamp')]:
            summary['opt_in']=self.authorized(pod,controllers)
            if summary['phase']=='Succeeded':continue
            states=pod.get('status',{}).get('containerStatuses',[])
            waiting=[s.get('state',{}).get('waiting',{}).get('reason') for s in states]
            if not summary['ready']:
                reason=next((r for r in waiting if r),summary['phase'] or 'NotReady')
                if reason=='Running':reason='ProbeNotReady'
                if any(s.get('lastState',{}).get('terminated',{}).get('reason')=='OOMKilled' and time.time()-memory_gitops.timestamp(s['lastState']['terminated'].get('finishedAt',''))<1800 for s in states):reason='OOMKilled（持续异常，需评估内存）'
                if pod_in_startup_grace(pod, reason, summary['restarts']):continue
                inc_obj={'kind':'Pod',**summary,'reason':reason}
                if len([x for x in incidents if x.get('kind')=='Pod' and x.get('diagnostics')])<3:
                    diag_info=self.pod_diagnostics(pod)
                    if diag_info:inc_obj['diagnostics']=diag_info
                incidents.append(inc_obj)
            # lastState survives recovery: a Ready Pod's previous OOM is not a
            # current Pod incident. Repeated recent OOMs are evaluated separately
            # by memory_gitops.observe below, even when the Pod is now Ready.
        for pvc in pvcs:
            meta=pvc['metadata'];key=(meta['namespace'],meta['name']);metric=metrics.get(key,{})
            storage_class=scs.get(pvc['spec'].get('storageClassName'),{})
            item={'namespace':key[0],'name':key[1],'uid':meta['uid'],'requested':pvc['spec']['resources']['requests']['storage'],
                  'capacity':pvc.get('status',{}).get('capacity',{}).get('storage'),'phase':pvc.get('status',{}).get('phase'),
                  'storageClass':pvc['spec'].get('storageClassName'),'expandable':storage_class.get('allowVolumeExpansion') is True,
                  'opt_in':meta.get('labels',{}).get('obserai.io/auto')=='true'}
            inventory.append(item)
            if metric.get('capacity',0)>0 and 'used' in metric:
                percent=metric['used']/metric['capacity']*100
                volumes.append({**item,**metric,'percent':round(percent,2),'basis':'kubelet_volume_stats','fresh':metric.get('age',1e9)<120})
                if percent>=70 and str(item.get('storageClass') or '').lower() not in ('local-path','local-storage','hostpath'):incidents.append({'kind':'PVC',**item,'reason':'PVC容量接近上限','percent':round(percent,2),'metric':metric})
        if self.ceiling.get('demo'):
            try:
                usage=self.demo(pods);percent=usage['used']/usage['capacity']*100
                volumes.append({'namespace':NS,'name':'obserai-cache','percent':round(percent,2),**usage,'fresh':True,'basis':'测试缓存字节数 / PVC申请容量；不代表宿主磁盘已满'})
                if percent>=90:incidents.append({'kind':'DemoCache','namespace':NS,'name':'obserai-cache','reason':'专用测试缓存超过90%','percent':round(percent,2)})
            except Exception as exc:errors.append({'source':'sandbox-cache','error':redact(exc)})
        for n in nodes:
            bad=[]
            if not n['ready']:bad.append('NotReady')
            if n['disk_pressure']:bad.append('DiskPressure')
            if n['memory_pressure']:bad.append('MemoryPressure')
            if n['pid_pressure']:bad.append('PIDPressure')
            if bad:
                incidents.append({'kind':'Node','namespace':'_cluster','name':n['name'],'reason':'/'.join(bad),'node':n})
        for d in node_disks:
            if d['percent']>=75 or (d.get('inode_percent') or 0)>=80:
                incidents.append({'kind':'NodeDisk','namespace':'_cluster','name':d['node']+':'+d['mountpoint'],'reason':'节点磁盘/Inode使用率偏高','percent':d['percent'],'inode_percent':d.get('inode_percent'),'disk':d})
        incidents.extend(memory_gitops.observe(self,pods,controllers))
        reported_ceiling=copy.deepcopy(self.ceiling)
        if 'memory_gitops' in reported_ceiling:
            reported_ceiling['memory_gitops']={'enabled':bool(self.ceiling['memory_gitops'].get('enabled')),'route_count':len(self.ceiling['memory_gitops'].get('routes',[]))}
        state={'version':VERSION,'environment':ENV,'pod_count':len(summaries),'pods':summaries[:1000],'pvc_inventory':inventory,
               'volumes':volumes,'nodes':nodes,'node_disks':node_disks[:500],'incidents':incidents,'warning_events':events[:100],'errors':errors,
               'capabilities':{'ai_decision_gate':True,'node_disk_monitoring':True,'memory_gitops':memory_gitops.memory_status(self),'demo':bool(self.ceiling.get('demo')),'local_ceiling':reported_ceiling,'storageclasses':[{'name':name,'expandable':sc.get('allowVolumeExpansion') is True} for name,sc in scs.items()]},
               'controller_status':{'pending':sum(a['status']=='pending' for a in self.state['actions'].values()),'policy_revision':self.state['revision']}}
        return state,{'pods':pods,'pvcs':pvcs,'controllers':controllers,'storageclasses':scs}

    def owner(self,pod,controllers):
        namespace=pod['metadata']['namespace'];owner=next((o for o in pod['metadata'].get('ownerReferences',[]) if o.get('controller')),None)
        if not owner or owner['kind']!='ReplicaSet':raise ValueError('只自动处理Deployment控制的Pod')
        rs=controllers.get((namespace,'replicasets',owner['name']))
        if not rs or rs['metadata']['uid']!=owner['uid']:raise ValueError('ReplicaSet身份无法验证')
        deployment=next((o for o in rs['metadata'].get('ownerReferences',[]) if o.get('controller') and o['kind']=='Deployment'),None)
        obj=controllers.get((namespace,'deployments',deployment['name'])) if deployment else None
        if not obj or obj['metadata']['uid']!=deployment['uid']:raise ValueError('Deployment身份无法验证')
        return {'namespace':namespace,'name':obj['metadata']['name'],'uid':obj['metadata']['uid']}

    def eligible(self,incident,policy,observations):
        namespace=incident['namespace'];key=incident['kind']+'/'+namespace+'/'+incident['name']
        if not policy['enabled']:raise ValueError('本环境自动处置已暂停')
        if namespace not in policy['namespaces']:raise ValueError('该命名空间仅监测，未授权自动处置')
        if any(e['source'] in (namespace,namespace+'-controllers') for e in observations['errors']):raise ValueError('采集不完整，禁止执行')
        if incident['kind']=='Memory':
            if not policy.get('memory_resize'):raise ValueError('内存调整尚未启用')
            if any(e.get('source') not in ('nodes','prometheus-node-disk') for e in observations['errors']):raise ValueError('采集存在错误，禁止内存调整')
            memory_gitops.budget(self,incident)
            return memory_gitops.key(incident)
        if incident['kind'] in ('Node','NodeDisk'):raise ValueError('节点及数据盘异常仅监测告警，不自动处置')
        if incident['kind']=='DemoCache':
            if not self.ceiling.get('demo') or not policy['demo_cleanup']:raise ValueError('测试缓存清理未启用')
            return key
        if not incident.get('opt_in'):raise ValueError('资源未显式授权 obserai.io/auto=true')
        if incident['kind']=='Pod':
            if not policy['pod_restart']:raise ValueError('Pod自动恢复未启用')
            if incident['reason'] not in ('CrashLoopBackOff','ProbeNotReady'):raise ValueError('该原因不能通过安全重建自动解决')
            first=self.state['first_seen'].setdefault(incident['uid'],time.time())
            if time.time()-first<policy['pod_grace_seconds']:raise ValueError('异常仍在观察期')
        elif incident['kind']=='PVC':
            if not policy['pvc_expand']:raise ValueError('本环境未启用PVC扩容')
            if incident['percent']<policy['pvc_threshold_percent']:raise ValueError('尚未达到扩容阈值')
            if incident['metric'].get('age',1e9)>=120:raise ValueError('容量指标已过期，禁止执行')
        return key

    def authorized(self,pod,controllers):
        labels=pod['metadata'].get('labels',{})
        if labels.get('obserai.io/auto')=='false':return False
        ns=pod['metadata']['namespace']
        if ns not in self.ceiling.get('uid_only_namespaces',[]) and labels.get('obserai.io/auto')=='true':return True
        try:owner=self.owner(pod,controllers)
        except ValueError:return False
        allowlist=self.ceiling.get('deployment_allowlist',[])
        if allowlist:
            if not any(g.get('namespace')==owner['namespace'] and g.get('uid')==owner['uid'] for g in allowlist):return False
        elif not (self.ceiling.get('auto_authorize_deployments') and ns in self.ceiling.get('auto_namespaces',[])):
            return False
        obj=controllers[(owner['namespace'],'deployments',owner['name'])]
        spec=obj['spec']
        return not spec.get('paused') and spec.get('replicas',1)>0 and stateless(spec['template']['spec']) and stateless(pod.get('spec',{}))

    def budget(self,key,policy):
        now=time.time();records=[a for a in self.state['actions'].values() if a['key']==key]
        if any(a['status']=='pending' for a in records):raise ValueError('上次动作仍在验证')
        if any(a['status']=='pending' and a.get('kind') in ('Pod','Memory') for a in self.state['actions'].values()):raise ValueError('已有工作负载动作正在恢复验证，串行执行下一次修复')
        if records and now-max(a['ts'] for a in records)<policy['cooldown_seconds']:raise ValueError('动作处于冷却期')
        today=[a for a in records if now-a['ts']<86400]
        if any(a['status']=='failed' for a in today):raise ValueError('恢复验证失败，已熔断24小时')
        if len(today)>=policy['max_actions_per_day']:raise ValueError('达到24小时动作上限')

    def verify_actions(self,observations,raw):
        for action in list(self.state['actions'].values()):
            if action['status']!='pending':continue
            ok=False;after={}
            if action['kind']=='Memory':
                if observations['errors']:action.pop('stable_since',None)
                else:ok=memory_gitops.verify(self,action,observations,raw)
                after={'target_size':action['memory_plan']['limit'],'git_commit':action.get('git_commit'),'stable_seconds':900}
            elif action['kind']=='Pod':
                owner=action['owner']
                for pod in raw['pods']:
                    summary=self.pod_summary(pod)
                    if summary['namespace']!=action['namespace'] or not summary['ready'] or summary['uid']==action['resource_uid']:continue
                    try:pod_owner=self.owner(pod,raw['controllers'])
                    except ValueError:continue
                    # An already-existing healthy replica is not evidence of recovery.
                    if pod_owner['uid']==owner['uid'] and summary['uid'] not in action['existing_uids']:
                        ok=True;after=summary;break
            elif action['kind']=='PVC':
                pvc=next((p for p in raw['pvcs'] if p['metadata']['uid']==action['resource_uid']),None)
                metric=next((v for v in observations['volumes'] if v.get('uid')==action['resource_uid'] and v.get('fresh')),None)
                if pvc and metric:
                    capacity=quantity(pvc.get('status',{}).get('capacity',{}).get('storage','0'))
                    ok=capacity>=quantity(action['target_size']) and metric.get('capacity',0)>=quantity(action['target_size']) and metric['percent']<action['threshold'] and not any(c.get('status')=='True' for c in pvc.get('status',{}).get('conditions',[]))
                    after={'capacity':pvc.get('status',{}).get('capacity'),'usage_percent':metric['percent']}
            else:
                after=next((v for v in observations['volumes'] if v['namespace']==NS and v['name']=='obserai-cache' and v.get('used')==0),{})
                ok=bool(after)
            if ok:
                action['status']='recovered';self.emit('verify',action['key'],'recovered','已通过后续真实采集确认恢复',action['resource_uid'],action.get('before'),after)
            elif time.time()-action['ts']>action['verify_seconds']:
                action['status']='failed';self.emit('verify',action['key'],'failed','恢复超时；同一资源动作熔断24小时',action['resource_uid'],action.get('before'))
        self.save()

    def execute(self,incident,policy,observations,raw):
        self.eligible(incident,policy,observations)
        if incident['kind']=='Memory':
            return self.execute_memory(incident,policy,observations,raw)
        key=incident['kind']+'/'+incident['namespace']+'/'+incident['name'];pod=None;target=None;owner=None
        if incident['kind']=='Pod':
            pod=next(p for p in raw['pods'] if p['metadata']['uid']==incident['uid'])
            owner=self.owner(pod,raw['controllers']);key='Pod/'+owner['namespace']+'/'+owner['uid']
            fresh=self.kube('/api/v1/namespaces/'+incident['namespace']+'/pods/'+incident['name'])
            if fresh['metadata']['uid']!=incident['uid'] or fresh['metadata'].get('deletionTimestamp') or self.pod_summary(fresh)['ready'] or not self.authorized(fresh,raw['controllers']):raise ValueError('Pod已恢复、身份变化或授权失效，取消重建')
        elif incident['kind']=='PVC':
            target=next(p for p in raw['pvcs'] if p['metadata']['uid']==incident['uid'])
            storage_class=raw['storageclasses'].get(target['spec'].get('storageClassName'),{})
            size=pvc_target(target,storage_class,policy)
        self.budget(key,policy)
        decision=self.assert_ai(incident,raw)
        aid=str(uuid.uuid4());action={'id':aid,'key':key,'namespace':incident['namespace'],'kind':incident['kind'],'status':'pending','ts':time.time(),
            'verify_seconds':policy['verification_seconds'],'resource_uid':incident.get('uid'),'before':{k:incident.get(k) for k in ('name','reason','percent','ready','requested')}}
        if pod:
            action['owner']=owner;action['existing_uids']=[p['metadata']['uid'] for p in raw['pods'] if p['metadata']['namespace']==incident['namespace']]
        if target:action.update(target_size=size,threshold=policy['pvc_threshold_percent'])
        self.state['actions'][aid]=action
        # Write-ahead reservation prevents an Agent restart from repeating a non-idempotent action.
        self.save();self.emit('prepare',key,'prepared','策略、本地授权、预算、资源身份校验通过',incident.get('uid'),action['before'])
        try:
            if pod:
                self.kube('/api/v1/namespaces/'+incident['namespace']+'/pods/'+incident['name']+'/eviction','POST',
                          {'apiVersion':'policy/v1','kind':'Eviction','metadata':{'name':incident['name'],'namespace':incident['namespace']},'deleteOptions':{'preconditions':{'uid':incident['uid']}}})
                label='evict-pod'
            elif target:
                m=target['metadata'];self.kube('/api/v1/namespaces/'+m['namespace']+'/persistentvolumeclaims/'+m['name'],'PATCH',[
                    {'op':'test','path':'/metadata/uid','value':m['uid']},
                    {'op':'test','path':'/metadata/resourceVersion','value':m['resourceVersion']},
                    {'op':'test','path':'/spec/resources/requests/storage','value':target['spec']['resources']['requests']['storage']},
                    {'op':'replace','path':'/spec/resources/requests/storage','value':size}],patch=True)
                label='expand-pvc'
            else:self.demo(raw['pods'],'cleanup');label='cleanup-demo-cache'
            self.emit(label,key,'executed','AI批准（'+str(decision['model'])+'）：'+str(decision['reason'])+'；动作已提交，等待后续观测验证恢复',incident.get('uid'),action['before'],{'target_size':action.get('target_size'),'ai_decision_id':decision['id'],'ai_model':decision['model'],'confidence':decision['confidence']})
        except Exception as exc:
            action['status']='blocked';self.emit('execute',key,'blocked','API拒绝或执行失败：'+redact(exc),incident.get('uid'))
        self.save()

    def execute_memory(self,incident,policy,observations,raw):
        p=memory_gitops.plan(self,incident,raw)
        if memory_gitops.stable_target(p)!=memory_gitops.stable_target(incident['memory_plan']):raise ValueError('内存调整目标或仓库版本变化，重新评估')
        decision=self.assert_ai(incident,raw);memory_gitops.budget(self,incident)
        aid=str(uuid.uuid4());key=memory_gitops.key(incident)
        action={'id':aid,'key':key,'namespace':incident['namespace'],'name':incident['name'],'kind':'Memory','status':'pending','ts':time.time(),
            'verify_seconds':1800,'resource_uid':incident['uid'],'memory_plan':p,'before':{'name':incident['name'],'reason':incident['reason'],'resources':p['old_resources']}}
        self.state['actions'][aid]=action;self.save()
        self.emit('prepare',key,'prepared','内存调整已预留预算：'+p.get('mode','gitops'),incident['uid'],action['before'])
        try:
            if p.get('mode')=='direct':
                memory_gitops.direct_patch(self,incident,p)
                action_name='resize-memory-direct';detail='AI批准后已直接调整非GitOps服务内存；等待滚动完成及15分钟无OOM验证'
            else:
                revision=memory_gitops.commit(self,incident,p);action['git_commit']=revision;self.save()
                memory_gitops.sync(self,incident,p,revision)
                action_name='resize-memory-gitops';detail='AI批准后已提交仓库并定向同步；等待滚动完成及15分钟无OOM验证'
            self.emit(action_name,key,'executed',detail,incident['uid'],action['before'],{'target_size':p['limit'],'request':p['request'],'git_commit':action.get('git_commit'),'ai_decision_id':decision['id'],'ai_model':decision['model']})
        except Exception as exc:
            action['status']='blocked';self.emit('execute',key,'blocked','内存调整失败，停止重试并等待人工检查：'+redact(exc),incident['uid'],action['before'],{'git_commit':action.get('git_commit')})
        self.save()

    def proposal(self,incident,raw):
        kind=incident['kind'];owner_uid='';size=''
        if kind=='Memory':
            owner_uid=incident['uid'];size=canonical(memory_gitops.stable_target(incident['memory_plan'])).decode()
        elif kind=='Pod':
            pod=next(p for p in raw['pods'] if p['metadata']['uid']==incident['uid'])
            owner=self.owner(pod,raw['controllers']);owner_uid=owner['uid']
        elif kind=='PVC':
            pvc=next(p for p in raw['pvcs'] if p['metadata']['uid']==incident['uid'])
            size=pvc_target(pvc,raw['storageclasses'].get(pvc['spec'].get('storageClassName'),{}),self.policy)
        return {'environment':ENV,'revision':self.state['revision'],'kind':kind,'namespace':incident['namespace'],'name':incident['name'],
                'uid':incident.get('uid') or kind+'/'+incident['namespace']+'/'+incident['name'],'owner_uid':owner_uid,'reason':incident['reason'],
                'action':('resize-memory-direct' if kind=='Memory' and incident['memory_plan'].get('mode')=='direct' else {'Pod':'evict-pod','PVC':'expand-pvc','DemoCache':'cleanup-demo-cache','Memory':'resize-memory-gitops'}[kind]),'target_size':size}

    def proposals(self,observations,raw):
        result=[]
        if not self.policy or time.time()>=self.policy_until:return result
        for incident in observations['incidents']:
            try:
                self.eligible(incident,self.policy,observations)
                if incident['kind']=='Memory':incident['memory_plan']=memory_gitops.plan(self,incident,raw)
                p=self.proposal(incident,raw)
                key='Pod/'+p['namespace']+'/'+p['owner_uid'] if p['kind']=='Pod' else p['kind']+'/'+p['namespace']+'/'+p['name']
                if incident['kind']!='Memory':self.budget(key,self.policy)
                evidence={'incident':incident,'errors':observations['errors'],
                          'recent_warning_events':[e for e in observations.get('warning_events',[]) if e.get('namespace')==p['namespace'] and e.get('object')==p['name']][:8],
                          'rule_checks':'本地范围、连续异常观察期、控制器身份、工作负载授权和次数预算已通过'}
                if p['kind']=='Memory':evidence['memory_plan']=incident['memory_plan']
                elif p['kind']=='Pod':
                    d=next(d for (ns,kind,_),d in raw['controllers'].items() if ns==p['namespace'] and kind=='deployments' and d['metadata']['uid']==p['owner_uid'])
                    pod=next(x for x in raw['pods'] if x['metadata']['uid']==incident['uid'])
                    evidence.update(owner={'kind':'Deployment','uid':p['owner_uid'],'replicas':d['spec'].get('replicas',1)},persistent_business_storage=not stateless(pod.get('spec',{})),observed_abnormal_seconds=int(time.time()-self.state['first_seen'][incident['uid']]))
                elif p['kind']=='PVC':evidence['storage']=next(v for v in observations['pvc_inventory'] if v['uid']==p['uid'])
                result.append({'id':hashlib.sha256(canonical(p)).hexdigest(),'proposal':p,'evidence':evidence})
                if len(result)>=3:break
            except (ValueError,KeyError,StopIteration) as exc:
                if incident['kind']=='Memory':incident['disposition']=str(exc)
                continue
            except Exception as exc:
                incident['disposition']='候选动作检查失败，禁止执行：'+redact(exc)
                continue
        return result

    def assert_ai(self,incident,raw):
        p=self.proposal(incident,raw);identity=hashlib.sha256(canonical(p)).hexdigest()
        decision=getattr(self,'ai_decisions',{}).get(identity,{})
        if not getattr(self,'ai_required',False) or time.time()>=self.policy_until:raise ValueError('AI决策通道尚未就绪或策略已过期，禁止执行')
        if decision.get('status')!='approved':raise ValueError('AI决策：'+str(decision.get('status','等待模型评估'))+'；'+str(decision.get('reason','尚未取得批准')))
        if decision.get('id')!=identity or decision.get('expires',0)<=time.time()+5 or type(decision.get('confidence')) not in (int,float) or not 0.85<=decision['confidence']<=1:raise ValueError('AI批准已过期、置信度不足或身份不匹配，禁止执行')
        return decision

    def remediate(self,observations,raw):
        if not self.policy or time.time()>=self.policy_until:return
        attempted=False
        for incident in observations['incidents']:
            incident['automatic']=False
            try:
                self.eligible(incident,self.policy,observations)
                if incident['kind']=='Memory' and 'memory_plan' not in incident:raise ValueError(incident.get('disposition','等待内存证据和仓库检查'))
                # Evaluate capability before advertising an action as automatic.
                if incident['kind']=='PVC':
                    pvc=next(p for p in raw['pvcs'] if p['metadata']['uid']==incident['uid'])
                    pvc_target(pvc,raw['storageclasses'].get(pvc['spec'].get('storageClassName'),{}),self.policy)
                if incident['kind']=='Pod':self.owner(next(p for p in raw['pods'] if p['metadata']['uid']==incident['uid']),raw['controllers'])
                incident['automatic']=True;incident['disposition']='符合自动处置策略'
                if self.policy['enabled'] and not attempted:
                    self.execute(incident,self.policy,observations,raw);attempted=True
            except (ValueError,StopIteration) as exc:incident['disposition']=str(exc) or '资源状态已变化'
            except Exception as exc:incident['disposition']='执行检查失败：'+redact(exc)
        self.save()

    def cycle(self):
        observations,raw=self.collect()
        self.verify_actions(observations,raw)
        observations['proposals']=self.proposals(observations,raw)
        # A fresh, signed heartbeat is required before any new action.
        sent=list(self.state['audit'][:200]);observations.update(audit=sent,acks=self.acks)
        response=self.request(self.hub+'/agent/report','POST',observations,self.token,self.hctx)
        message=check_envelope(response,self.token)
        if message.get('environment')!=ENV:raise ValueError('环境身份不匹配')
        if type(message.get('revision')) is not int or message['revision']<self.state['revision']:raise ValueError('策略版本回退被拒绝')
        self.policy=effective_policy(message['policy'],self.ceiling);self.policy_until=message['expires_at'];self.state['revision']=message['revision']
        self.ai_required=message.get('ai_execution_required') is True;self.ai_decisions=message.get('decisions',{})
        acknowledged={a['id'] for a in sent};self.state['audit']=[a for a in self.state['audit'] if a['id'] not in acknowledged];self.acks=[]
        for command in message.get('commands',[]):
            cid=command['id']
            if cid in self.state['done']:self.acks.append({'id':cid,'status':'already-processed'});continue
            if not self.ceiling.get('demo') or command.get('expires',0)<time.time() or command.get('action') not in ('pod-fault','pvc-fill'):
                self.acks.append({'id':cid,'status':'rejected'});continue
            self.state['done'][cid]=time.time();self.save()
            try:
                self.demo(raw['pods'],{'pod-fault':'crash','pvc-fill':'fill'}[command['action']])
                self.emit('demo-inject',NS,'executed',command['action']);self.acks.append({'id':cid,'status':'executed'})
            except Exception as exc:self.acks.append({'id':cid,'status':'failed','error':redact(exc)})
        self.remediate(observations,raw)
        # Send the evaluated disposition on the next report, without a second side effect.
        self.state['last_cycle']=time.time();self.state['done']={k:v for k,v in self.state['done'].items() if time.time()-v<86400}
        self.state['first_seen']={k:v for k,v in self.state['first_seen'].items() if k in {i.get('uid') for i in observations['incidents'] if i.get('kind')=='Pod' and i.get('reason') in ('CrashLoopBackOff','ProbeNotReady')}}
        self.state['actions']={k:v for k,v in self.state['actions'].items() if v['status']=='pending' or time.time()-v['ts']<(7*86400 if v['kind']=='Memory' else 172800)}
        self.save()
        # Last observations include policy decisions, while audit delivery remains durable.
        current=copy.deepcopy(observations);current.update(audit=self.state['audit'][:200],acks=self.acks)
        try:
            self.request(self.hub+'/agent/report','POST',current,self.token,self.hctx)
        except Exception:pass
        print(json.dumps({'version':VERSION,'environment':ENV,'pods':observations['pod_count'],'incidents':len(observations['incidents']),
            'effective_auto_namespaces':self.policy['namespaces'],'errors':observations['errors']},ensure_ascii=False),flush=True)

if __name__=='__main__':
    if '--healthcheck' in sys.argv:
        data=json.loads(STATE_PATH.read_text());sys.exit(0 if time.time()-data.get('last_cycle',0)<300 else 1)
    controller=Controller()
    while True:
        try:controller.cycle()
        except Exception as exc:
            controller.policy_until=0;print(json.dumps({'error':redact(exc),'new_actions':'paused'}),flush=True)
        time.sleep(10)
