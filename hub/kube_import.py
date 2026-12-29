"""Lightweight pure-stdlib kubeconfig parser and Kubernetes manifest applier.

Inspired by Kite's kubeconfig cluster import flow: parses YAML/JSON kubeconfig
(clusters, contexts, users) with zero third-party dependencies and can apply
the rendered ObserAI Agent manifest directly to a reachable Kubernetes API server.
"""
import base64
import json
import os
import re
import ssl
import tempfile
import urllib.error
import urllib.request


def _unquote(val):
    val = val.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1]
    return val


def _strip_comment(line):
    in_s = False
    in_d = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == '#' and not in_s and not in_d:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(val):
    raw = val.strip()
    if raw == '' or raw in ('null', '~', 'Null', 'NULL'):
        return None
    if raw in ('true', 'True', 'TRUE'):
        return True
    if raw in ('false', 'False', 'FALSE'):
        return False
    if (raw.startswith('"') and raw.endswith('"')) or (raw.startswith("'") and raw.endswith("'")):
        return raw[1:-1]
    if raw.startswith('{') and raw.endswith('}'):
        try:
            return json.loads(raw)
        except Exception:
            return {}
    if raw.startswith('[') and raw.endswith(']'):
        try:
            return json.loads(raw)
        except Exception:
            return []
    return raw


def _parse_yaml_lines(text):
    """Minimal indentation-based YAML parser sufficient for Kubernetes kubeconfig files."""
    stripped = text.lstrip()
    if stripped.startswith('{'):
        return json.loads(stripped)

    lines = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip() or cleaned.strip() in ('---', '...'):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(' '))
        lines.append((indent, cleaned.lstrip(' ')))

    def parse_block(idx, min_indent):
        if idx >= len(lines):
            return None, idx
        cur_indent, content = lines[idx]
        if cur_indent < min_indent:
            return None, idx
        if content.startswith('- ') or content == '-':
            arr = []
            while idx < len(lines) and lines[idx][0] == cur_indent and (lines[idx][1].startswith('- ') or lines[idx][1] == '-'):
                item_str = lines[idx][1][1:].lstrip(' ')
                idx += 1
                if not item_str:
                    val, idx = parse_block(idx, cur_indent + 1)
                    arr.append(val)
                elif ':' in item_str and not item_str.startswith(('"', "'")):
                    key, _, rest = item_str.partition(':')
                    obj = {}
                    rest = rest.strip()
                    if rest:
                        obj[_unquote(key)] = _parse_scalar(rest)
                    else:
                        next_min = cur_indent if (idx < len(lines) and lines[idx][0] == cur_indent and lines[idx][1].startswith('-')) else cur_indent + 1
                        child, idx = parse_block(idx, next_min)
                        obj[_unquote(key)] = child
                    while idx < len(lines) and lines[idx][0] > cur_indent:
                        sub_indent, sub_line = lines[idx]
                        if ':' not in sub_line:
                            idx += 1
                            continue
                        sk, _, sr = sub_line.partition(':')
                        idx += 1
                        sr = sr.strip()
                        if sr:
                            obj[_unquote(sk)] = _parse_scalar(sr)
                        else:
                            next_min = sub_indent if (idx < len(lines) and lines[idx][0] == sub_indent and lines[idx][1].startswith('-')) else sub_indent + 1
                            child, idx = parse_block(idx, next_min)
                            obj[_unquote(sk)] = child
                    arr.append(obj)
                else:
                    arr.append(_parse_scalar(item_str))
            return arr, idx

        obj = {}
        while idx < len(lines) and lines[idx][0] == cur_indent and not lines[idx][1].startswith('- '):
            line = lines[idx][1]
            if ':' not in line:
                idx += 1
                continue
            key, _, rest = line.partition(':')
            idx += 1
            rest = rest.strip()
            if rest in ('|', '>', '|-', '>-'):
                block_lines = []
                while idx < len(lines) and lines[idx][0] > cur_indent:
                    block_lines.append(lines[idx][1])
                    idx += 1
                obj[_unquote(key)] = '\n'.join(block_lines)
            elif rest:
                obj[_unquote(key)] = _parse_scalar(rest)
            else:
                next_min = cur_indent if (idx < len(lines) and lines[idx][0] == cur_indent and lines[idx][1].startswith('-')) else cur_indent + 1
                child, idx = parse_block(idx, next_min)
                obj[_unquote(key)] = child
        return obj, idx

    doc, _ = parse_block(0, 0)
    if not isinstance(doc, dict):
        raise ValueError('无效的 kubeconfig 格式')
    return doc


def sanitize_env_id(name):
    slug = re.sub(r'[^a-z0-9-]+', '-', str(name or '').lower()).strip('-')
    slug = re.sub(r'-{2,}', '-', slug)[:50].strip('-')
    return slug or 'k8s-cluster'


def parse_kubeconfig(raw_text):
    """Parse kubeconfig text and return normalized context entries."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError('kubeconfig 内容不能为空')
    if len(raw_text) > 512 * 1024:
        raise ValueError('kubeconfig 文件过大（最大 512KB）')
    doc = _parse_yaml_lines(raw_text)

    clusters_map = {}
    for item in (doc.get('clusters') or []):
        if isinstance(item, dict) and item.get('name'):
            clusters_map[str(item['name'])] = item.get('cluster') or {}

    users_map = {}
    for item in (doc.get('users') or []):
        if isinstance(item, dict) and item.get('name'):
            users_map[str(item['name'])] = item.get('user') or {}

    current_ctx = str(doc.get('current-context') or '')
    contexts = []
    for item in (doc.get('contexts') or []):
        if not isinstance(item, dict) or not item.get('name'):
            continue
        ctx_name = str(item['name'])
        ctx_body = item.get('context') or {}
        cluster_name = str(ctx_body.get('cluster') or '')
        user_name = str(ctx_body.get('user') or '')
        cluster_cfg = clusters_map.get(cluster_name) or {}
        user_cfg = users_map.get(user_name) or {}
        server = str(cluster_cfg.get('server') or '').strip()
        if not server:
            continue
        contexts.append({
            'context': ctx_name,
            'cluster_name': cluster_name,
            'user_name': user_name,
            'server': server,
            'is_current': ctx_name == current_ctx,
            'suggested_id': sanitize_env_id(ctx_name or cluster_name),
            'cluster': cluster_cfg,
            'user': user_cfg,
        })

    if not contexts and clusters_map:
        first_user = next(iter(users_map.values()), {})
        for cname, ccfg in clusters_map.items():
            server = str(ccfg.get('server') or '').strip()
            if not server:
                continue
            contexts.append({
                'context': cname,
                'cluster_name': cname,
                'user_name': '',
                'server': server,
                'is_current': len(contexts) == 0,
                'suggested_id': sanitize_env_id(cname),
                'cluster': ccfg,
                'user': first_user,
            })

    if not contexts:
        raise ValueError('未在 kubeconfig 中解析到有效的集群配置')
    return contexts


def _resource_paths(obj):
    api_version = obj['apiVersion']
    kind = obj['kind']
    meta = obj['metadata']
    name = meta['name']
    ns = meta.get('namespace')

    plural_map = {
        'Namespace': ('/api/v1/namespaces', False),
        'ServiceAccount': ('/api/v1/namespaces/{ns}/serviceaccounts', True),
        'Secret': ('/api/v1/namespaces/{ns}/secrets', True),
        'ConfigMap': ('/api/v1/namespaces/{ns}/configmaps', True),
        'PersistentVolumeClaim': ('/api/v1/namespaces/{ns}/persistentvolumeclaims', True),
        'Deployment': ('/apis/apps/v1/namespaces/{ns}/deployments', True),
        'Role': ('/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles', True),
        'RoleBinding': ('/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings', True),
        'ClusterRole': ('/apis/rbac.authorization.k8s.io/v1/clusterroles', False),
        'ClusterRoleBinding': ('/apis/rbac.authorization.k8s.io/v1/clusterrolebindings', False),
    }
    if kind not in plural_map:
        raise ValueError(f'不支持自动部署的资源类型: {api_version}/{kind}')
    tmpl, namespaced = plural_map[kind]
    col_path = tmpl.format(ns=ns) if namespaced else tmpl
    return col_path, f'{col_path}/{name}'


def apply_manifest_to_cluster(entry, manifest, timeout=10):
    """Apply a Kubernetes List manifest directly via K8s REST API using kubeconfig credentials."""
    cluster = entry['cluster']
    user = entry['user']
    server = str(cluster.get('server') or '').rstrip('/')
    if not server.startswith(('http://', 'https://')):
        raise RuntimeError('集群 APIServer 地址无效')

    headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
    token = user.get('token')
    if token:
        headers['Authorization'] = f'Bearer {token}'
    elif user.get('username') and user.get('password'):
        b64 = base64.b64encode(f"{user['username']}:{user['password']}".encode()).decode()
        headers['Authorization'] = f'Basic {b64}'

    temp_files = []
    try:
        ctx = ssl.create_default_context()
        if cluster.get('insecure-skip-tls-verify'):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif cluster.get('certificate-authority-data'):
            ca_pem = base64.b64decode(cluster['certificate-authority-data']).decode('utf-8')
            ctx.load_verify_locations(cadata=ca_pem)
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        if user.get('client-certificate-data') and user.get('client-key-data'):
            cf = tempfile.NamedTemporaryFile('wb', delete=False)
            kf = tempfile.NamedTemporaryFile('wb', delete=False)
            temp_files.extend([cf.name, kf.name])
            cf.write(base64.b64decode(user['client-certificate-data']))
            kf.write(base64.b64decode(user['client-key-data']))
            cf.close()
            kf.close()
            ctx.load_cert_chain(certfile=cf.name, keyfile=kf.name)

        items = manifest.get('items', []) if isinstance(manifest, dict) else []
        applied = 0
        for obj in items:
            col_path, item_path = _resource_paths(obj)
            body = json.dumps(obj).encode('utf-8')
            req = urllib.request.Request(server + col_path, data=body, headers=headers, method='POST')
            try:
                with urllib.request.urlopen(req, context=ctx, timeout=timeout):
                    applied += 1
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    # Resource already exists; update mutable resources, skip immutable PVC/Namespace
                    if obj['kind'] in ('Namespace', 'PersistentVolumeClaim'):
                        applied += 1
                        continue
                    put_req = urllib.request.Request(server + item_path, data=body, headers=headers, method='PUT')
                    try:
                        with urllib.request.urlopen(put_req, context=ctx, timeout=timeout):
                            applied += 1
                    except urllib.error.HTTPError as put_exc:
                        err_msg = put_exc.read(300).decode('utf-8', 'ignore')
                        raise RuntimeError(f"更新 {obj['kind']}/{obj['metadata']['name']} 失败 (HTTP {put_exc.code}): {err_msg}")
                else:
                    err_msg = exc.read(300).decode('utf-8', 'ignore')
                    raise RuntimeError(f"创建 {obj['kind']}/{obj['metadata']['name']} 失败 (HTTP {exc.code}): {err_msg}")
        return applied
    finally:
        for path in temp_files:
            try:
                os.unlink(path)
            except OSError:
                pass
