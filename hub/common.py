"""Policy validation and authenticated, expiring messages shared by hub and Agent."""
import copy, hashlib, hmac, json, math, re, time

VERSION = '0.2.0'
NAME = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
DEFAULT_POLICY = {
    'enabled': True, 'namespaces': ['obserai-sandbox'],
    'pod_restart': True, 'pod_grace_seconds': 120, 'memory_resize': False,
    'pvc_expand': False, 'pvc_threshold_percent': 90,
    'pvc_growth_percent': 20, 'pvc_max_gib': 200,
    'cooldown_seconds': 1800, 'max_actions_per_day': 2,
    'verification_seconds': 900, 'demo_cleanup': True,
}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

def sign(value, token):
    return hmac.new(token.encode(), canonical(value), hashlib.sha256).hexdigest()

def verify(value, signature, token):
    return isinstance(signature, str) and hmac.compare_digest(sign(value, token), signature)

def valid_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError('名称必须是小写字母、数字、连字符，最长63字符')
    return value

def validate_policy(value):
    if not isinstance(value, dict) or set(value)-set(DEFAULT_POLICY):
        raise ValueError('包含未知策略字段')
    result = copy.deepcopy(DEFAULT_POLICY)
    result.update(value)
    for key in ('enabled', 'pod_restart', 'pvc_expand', 'demo_cleanup', 'memory_resize'):
        if type(result[key]) is not bool:
            raise ValueError(key+' 必须是布尔值')
    namespaces = result['namespaces']
    if not isinstance(namespaces, list) or len(namespaces)>30:
        raise ValueError('命名空间数量超过限制')
    for namespace in namespaces: valid_name(namespace)
    if any(n in ('kube-system', 'argocd', 'obserai-system') for n in namespaces):
        raise ValueError('系统命名空间不能自动处置')
    result['namespaces'] = sorted(set(namespaces))
    ranges = {'pod_grace_seconds': (30,3600), 'pvc_threshold_percent': (70,99),
              'pvc_growth_percent': (10,100), 'pvc_max_gib': (1,16384),
              'cooldown_seconds': (60,86400), 'max_actions_per_day': (1,10),
              'verification_seconds': (60,3600)}
    for key,(low,high) in ranges.items():
        if type(result[key]) is not int or not low<=result[key]<=high:
            raise ValueError(f'{key} 必须介于 {low} 和 {high}')
    return result

def effective_policy(remote, ceiling):
    """A signed remote policy can narrow but cannot exceed installation-time grants."""
    p = validate_policy(remote)
    p['namespaces'] = sorted(set(p['namespaces']) & set(ceiling.get('auto_namespaces', [])))
    for action in ('pod_restart', 'pvc_expand', 'demo_cleanup', 'memory_resize'):
        p[action] = p[action] and bool(ceiling.get(action, False))
    p['pvc_max_gib'] = min(p['pvc_max_gib'], int(ceiling.get('pvc_max_gib', 200)))
    p['max_actions_per_day'] = min(p['max_actions_per_day'], int(ceiling.get('max_actions_per_day', 2)))
    p['cooldown_seconds'] = max(p['cooldown_seconds'], int(ceiling.get('cooldown_seconds', 300)))
    return p

def quantity(value):
    match = re.fullmatch(r'(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|K|M|G|T)?',str(value))
    if not match: raise ValueError('不支持的存储容量单位')
    factor = {'':1,'Ki':1024,'Mi':1024**2,'Gi':1024**3,'Ti':1024**4,
              'K':1000,'M':1000**2,'G':1000**3,'T':1000**4}[match[2] or '']
    return int(float(match[1])*factor)

def pvc_target(pvc, storage_class, policy):
    """Return an expansion target only when safe preconditions are satisfied."""
    metadata = pvc['metadata']
    if metadata.get('labels',{}).get('obserai.io/auto')!='true':
        raise ValueError('资源未显式授权 obserai.io/auto=true')
    if metadata.get('ownerReferences') or metadata.get('annotations',{}).get('argocd.argoproj.io/tracking-id') or metadata.get('labels',{}).get('argocd.argoproj.io/instance') or metadata.get('labels',{}).get('app.kubernetes.io/managed-by') in ('argocd','Helm'):
        raise ValueError('GitOps/Helm 管理的容量需要同步源配置，禁止直接覆盖')
    if storage_class.get('allowVolumeExpansion') is not True:
        raise ValueError('StorageClass 不支持扩容')
    if pvc.get('status',{}).get('phase')!='Bound': raise ValueError('PVC 尚未 Bound')
    if any(c.get('status')=='True' for c in pvc.get('status',{}).get('conditions',[])):
        raise ValueError('PVC 存在进行中或异常条件')
    current = quantity(pvc['spec']['resources']['requests']['storage'])
    actual = quantity(pvc.get('status',{}).get('capacity',{}).get('storage','0'))
    if actual<current: raise ValueError('上一次扩容尚未完成')
    target = math.ceil(current*(100+policy['pvc_growth_percent'])/100/(1024**3))
    if target>policy['pvc_max_gib']: raise ValueError('超过本环境容量上限')
    return str(target)+'Gi'

def envelope(body, token, ttl=90):
    now=time.time()
    message={'issued_at':now,'expires_at':now+ttl,**body}
    return {'message':message,'signature':sign(message,token)}

def check_envelope(packet, token, now=None):
    now=time.time() if now is None else now
    message=packet.get('message',{})
    if not verify(message,packet.get('signature'),token): raise ValueError('响应签名不匹配')
    if not message.get('issued_at',0)<=now+30 or not now<message.get('expires_at',0):
        raise ValueError('响应过期或时钟偏差过大')
    if message['expires_at']-message['issued_at']>300: raise ValueError('有效期超过上限')
    return message
