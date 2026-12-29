"""Alert evaluation engine, rules, silences, history, and Feishu alert dispatch."""
import datetime, fnmatch, hashlib, json, re, sqlite3, threading, time, uuid
import notifications

METRIC_TYPES = (
    'pod_not_ready',
    'pod_restarts',
    'pvc_usage',
    'node_disk_usage',
    'node_condition',
    'collector_error',
    'warning_event',
    'agent_offline',
    'oom_memory',
)
SEVERITIES = ('critical', 'warning', 'info')
SEVERITY_ORDER = {'critical': 0, 'warning': 1, 'info': 2}

DEFAULT_RULES = [
    {
        'id': 'rule-pod-not-ready',
        'name': 'Pod 持续未就绪 / 异常退出',
        'metric_type': 'pod_not_ready',
        'severity': 'critical',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 1,
        'duration_seconds': 60,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '检测处于非 Succeeded 且 Ready=false 的业务/中间件 Pod（含 CrashLoopBackOff、ImagePullBackOff、探针失败等）。',
    },
    {
        'id': 'rule-pod-restarts',
        'name': 'Pod 近期新增重启次数过高（15分钟窗口）',
        'metric_type': 'pod_restarts',
        'severity': 'warning',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 2,
        'duration_seconds': 0,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '增量检测：仅统计最近 15 分钟内新增的容器重启次数，忽略历史累计重启；15 分钟内无新重启后自动恢复。',
    },
    {
        'id': 'rule-pvc-high',
        'name': 'PVC 存储使用率偏高',
        'metric_type': 'pvc_usage',
        'severity': 'warning',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 70,
        'duration_seconds': 60,
        'cooldown_seconds': 3600,
        'notify_feishu': 1,
        'enabled': 1,
        'description': 'PVC 实际使用率达到 70% 时提前预警。',
    },
    {
        'id': 'rule-pvc-critical',
        'name': 'PVC 存储容量严重不足',
        'metric_type': 'pvc_usage',
        'severity': 'critical',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 85,
        'duration_seconds': 0,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': 'PVC 实际使用率达到 85% 时触发严重告警。',
    },
    {
        'id': 'rule-warning-events',
        'name': 'K8s 集群 Warning 异常事件（10分钟窗口）',
        'metric_type': 'warning_event',
        'severity': 'warning',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 1,
        'duration_seconds': 0,
        'cooldown_seconds': 3600,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '按命名空间与事件原因聚合最近 10 分钟内新发生的 K8s Warning 事件，忽略历史残留事件；10 分钟内无新事件后自动恢复。',
    },
    {
        'id': 'rule-agent-offline',
        'name': '集群 Agent 心跳失联',
        'metric_type': 'agent_offline',
        'severity': 'critical',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 120,
        'duration_seconds': 0,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '已启用的集群 Agent 超过阈值秒数未上报心跳时立即告警。',
    },
    {
        'id': 'rule-oom-memory',
        'name': '工作负载持续 OOM 内存风险',
        'metric_type': 'oom_memory',
        'severity': 'critical',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 1,
        'duration_seconds': 0,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '检测到工作负载发生连续 OOMKilled 异常时触发告警。',
    },
    {
        'id': 'rule-node-disk-high',
        'name': '节点磁盘 / 数据盘使用率偏高',
        'metric_type': 'node_disk_usage',
        'severity': 'warning',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 75,
        'duration_seconds': 60,
        'cooldown_seconds': 3600,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '节点系统盘/数据盘空间或 Inode 使用率达到 75% 时提前预警。',
    },
    {
        'id': 'rule-node-disk-critical',
        'name': '节点磁盘 / 数据盘容量严重不足',
        'metric_type': 'node_disk_usage',
        'severity': 'critical',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 85,
        'duration_seconds': 0,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '节点系统盘/数据盘空间或 Inode 使用率达到 85% 时触发严重告警。',
    },
    {
        'id': 'rule-node-unhealthy',
        'name': '节点异常（NotReady / DiskPressure）',
        'metric_type': 'node_condition',
        'severity': 'critical',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 1,
        'duration_seconds': 60,
        'cooldown_seconds': 1800,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '检测节点 NotReady、DiskPressure、MemoryPressure 或 PIDPressure 异常。',
    },
    {
        'id': 'rule-collector-error',
        'name': 'Agent 采集通道异常（RBAC / Prometheus）',
        'metric_type': 'collector_error',
        'severity': 'warning',
        'env_scope': '*',
        'namespace_pattern': '*',
        'threshold': 1,
        'duration_seconds': 120,
        'cooldown_seconds': 3600,
        'notify_feishu': 1,
        'enabled': 1,
        'description': '检测 Agent 持续上报的权限 403 或 Prometheus 指标查询失败，防止监控盲区。',
    },
]


def init(c):
    c.executescript('''
    CREATE TABLE IF NOT EXISTS alert_rules(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        metric_type TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'warning',
        env_scope TEXT NOT NULL DEFAULT '*',
        namespace_pattern TEXT NOT NULL DEFAULT '*',
        threshold REAL NOT NULL DEFAULT 1,
        duration_seconds INTEGER NOT NULL DEFAULT 0,
        cooldown_seconds INTEGER NOT NULL DEFAULT 1800,
        notify_feishu INTEGER NOT NULL DEFAULT 1,
        enabled INTEGER NOT NULL DEFAULT 1,
        description TEXT DEFAULT '',
        created REAL NOT NULL,
        updated REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS alerts(
        id TEXT PRIMARY KEY,
        rule_id TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        metric_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        env TEXT NOT NULL,
        env_name TEXT NOT NULL DEFAULT '',
        namespace TEXT NOT NULL DEFAULT '',
        resource TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'pending',
        silenced INTEGER NOT NULL DEFAULT 0,
        silence_id TEXT NOT NULL DEFAULT '',
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        fired_at REAL NOT NULL DEFAULT 0,
        resolved_at REAL NOT NULL DEFAULT 0,
        ack_at REAL NOT NULL DEFAULT 0,
        ack_by TEXT NOT NULL DEFAULT '',
        last_notified REAL NOT NULL DEFAULT 0,
        notify_count INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS alerts_status_idx ON alerts(status, env, severity);
    CREATE INDEX IF NOT EXISTS alerts_rule_env_idx ON alerts(rule_id, env, status);
    CREATE TABLE IF NOT EXISTS alert_silences(
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        env_scope TEXT NOT NULL DEFAULT '*',
        namespace_pattern TEXT NOT NULL DEFAULT '*',
        resource_pattern TEXT NOT NULL DEFAULT '*',
        severity TEXT NOT NULL DEFAULT '*',
        starts_at REAL NOT NULL,
        ends_at REAL NOT NULL,
        reason TEXT DEFAULT '',
        created_by TEXT DEFAULT 'admin',
        created REAL NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    );
    CREATE INDEX IF NOT EXISTS alert_silences_active_idx ON alert_silences(active, ends_at);
    CREATE TABLE IF NOT EXISTS alert_history(
        id TEXT PRIMARY KEY,
        alert_id TEXT NOT NULL,
        rule_id TEXT NOT NULL DEFAULT '',
        env TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'info',
        resource TEXT NOT NULL DEFAULT '',
        event_type TEXT NOT NULL,
        message TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '{}',
        ts REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS alert_history_ts_idx ON alert_history(ts DESC);
    CREATE TABLE IF NOT EXISTS pod_restart_state(
        env TEXT NOT NULL,
        pod_uid TEXT NOT NULL,
        namespace TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '',
        last_restarts INTEGER NOT NULL DEFAULT 0,
        last_seen REAL NOT NULL,
        PRIMARY KEY(env, pod_uid)
    );
    CREATE TABLE IF NOT EXISTS pod_restart_deltas(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        env TEXT NOT NULL,
        pod_uid TEXT NOT NULL,
        delta INTEGER NOT NULL,
        ts REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS pod_restart_deltas_idx ON pod_restart_deltas(env, pod_uid, ts);
    ''')
    c.execute(
        "UPDATE alert_rules SET name=?, threshold=?, description=? WHERE id='rule-pod-restarts' AND name='Pod 累计重启次数过高'",
        ('Pod 近期新增重启次数过高（15分钟窗口）', 2, '增量检测：仅统计最近 15 分钟内新增的容器重启次数，忽略历史累计重启；15 分钟内无新重启后自动恢复。'),
    )
    c.execute(
        "UPDATE alert_rules SET name=?, description=? WHERE id='rule-warning-events' AND name='K8s 集群 Warning 异常事件'",
        ('K8s 集群 Warning 异常事件（10分钟窗口）', '按命名空间与事件原因聚合最近 10 分钟内新发生的 K8s Warning 事件，忽略历史残留事件；10 分钟内无新事件后自动恢复。'),
    )
    c.execute('CREATE TABLE IF NOT EXISTS alert_meta(key TEXT PRIMARY KEY, val TEXT)')
    now = time.time()
    count = c.execute('SELECT count(*) FROM alert_rules').fetchone()[0]
    if count == 0:
        for r in DEFAULT_RULES:
            c.execute(
                '''INSERT OR IGNORE INTO alert_rules
                (id,name,metric_type,severity,env_scope,namespace_pattern,threshold,duration_seconds,cooldown_seconds,notify_feishu,enabled,description,created,updated)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (
                    r['id'], r['name'], r['metric_type'], r['severity'], r['env_scope'],
                    r['namespace_pattern'], r['threshold'], r['duration_seconds'],
                    r['cooldown_seconds'], r['notify_feishu'], r['enabled'],
                    r['description'], now, now,
                ),
            )
        c.execute("INSERT OR IGNORE INTO alert_meta(key,val) VALUES('node_disk_rules_v1','1')")
    elif not c.execute("SELECT 1 FROM alert_meta WHERE key='node_disk_rules_v1'").fetchone():
        new_ids = {'rule-node-disk-high', 'rule-node-disk-critical', 'rule-node-unhealthy', 'rule-collector-error'}
        for r in DEFAULT_RULES:
            if r['id'] in new_ids:
                c.execute(
                    '''INSERT OR IGNORE INTO alert_rules
                    (id,name,metric_type,severity,env_scope,namespace_pattern,threshold,duration_seconds,cooldown_seconds,notify_feishu,enabled,description,created,updated)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                    (
                        r['id'], r['name'], r['metric_type'], r['severity'], r['env_scope'],
                        r['namespace_pattern'], r['threshold'], r['duration_seconds'],
                        r['cooldown_seconds'], r['notify_feishu'], r['enabled'],
                        r['description'], now, now,
                    ),
                )
        c.execute("INSERT OR IGNORE INTO alert_meta(key,val) VALUES('node_disk_rules_v1','1')")


def _fp(rule_id, env, namespace, resource):
    raw = f'{rule_id}|{env}|{namespace}|{resource}'.encode('utf-8')
    return 'al-' + hashlib.sha256(raw).hexdigest()[:20]


def matches_pattern(value, pattern):
    pattern = (pattern or '*').strip()
    if not pattern or pattern == '*':
        return True
    val = (value or '').strip()
    for part in pattern.split(','):
        p = part.strip()
        if not p:
            continue
        if p == '*' or p == val:
            return True
        if fnmatch.fnmatch(val, p):
            return True
        if '*' not in p and '?' not in p and p in val:
            return True
    return False


def _log_history(c, alert_id, rule_id, env, severity, resource, event_type, message, detail=None, ts=None):
    c.execute(
        'INSERT INTO alert_history(id,alert_id,rule_id,env,severity,resource,event_type,message,detail,ts) VALUES(?,?,?,?,?,?,?,?,?,?)',
        (
            str(uuid.uuid4()),
            alert_id,
            rule_id or '',
            env or '',
            severity or 'info',
            resource or '',
            event_type,
            str(message)[:600],
            json.dumps(detail or {}, ensure_ascii=False)[:4000],
            time.time() if ts is None else ts,
        ),
    )


def find_matching_silence(silences, env, namespace, resource, severity, now):
    for s in silences:
        if not s['active']:
            continue
        if not (s['starts_at'] <= now < s['ends_at']):
            continue
        if s['env_scope'] not in ('*', '') and s['env_scope'] != env:
            continue
        if s['severity'] not in ('*', '') and s['severity'] != severity:
            continue
        if not matches_pattern(namespace, s['namespace_pattern']):
            continue
        if not matches_pattern(resource, s['resource_pattern']):
            continue
        return s
    return None


RESTART_WINDOW_SECONDS = 900
WARNING_EVENT_WINDOW_SECONDS = 600
TZ_CST = datetime.timezone(datetime.timedelta(hours=8))


def _parse_event_ts(value):
    if value is None or value == '':
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        text = re.sub(r'(\.\d{6})\d+', r'\1', text)
        dt = datetime.datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _fmt_cst(ts):
    return datetime.datetime.fromtimestamp(float(ts), TZ_CST).strftime('%Y-%m-%d %H:%M:%S UTC+8')


def _record_restart_deltas(c, env_id, payload, now):
    if not payload or not isinstance(payload, dict):
        return {}
    pods = payload.get('pods') or []
    recent_map = {}
    for pod in pods:
        if pod.get('phase') == 'Succeeded':
            continue
        uid = pod.get('uid') or (pod.get('namespace', '') + '/' + pod.get('name', ''))
        if not uid:
            continue
        restarts = int(pod.get('restarts') or 0)
        ns = pod.get('namespace', '')
        name = pod.get('name', '')
        row = c.execute('SELECT last_restarts FROM pod_restart_state WHERE env=? AND pod_uid=?', (env_id, uid)).fetchone()
        if row is None:
            c.execute(
                'INSERT INTO pod_restart_state(env,pod_uid,namespace,name,last_restarts,last_seen) VALUES(?,?,?,?,?,?)',
                (env_id, uid, ns, name, restarts, now),
            )
        else:
            prev = int(row['last_restarts'])
            if restarts > prev:
                c.execute(
                    'INSERT INTO pod_restart_deltas(env,pod_uid,delta,ts) VALUES(?,?,?,?)',
                    (env_id, uid, restarts - prev, now),
                )
            c.execute(
                'UPDATE pod_restart_state SET namespace=?,name=?,last_restarts=?,last_seen=? WHERE env=? AND pod_uid=?',
                (ns, name, restarts, now, env_id, uid),
            )
    cutoff = now - RESTART_WINDOW_SECONDS
    c.execute('DELETE FROM pod_restart_deltas WHERE ts<?', (now - 86400,))
    c.execute('DELETE FROM pod_restart_state WHERE last_seen<?', (now - 86400,))
    for r in c.execute(
        'SELECT pod_uid, SUM(delta) AS total FROM pod_restart_deltas WHERE env=? AND ts>=? GROUP BY pod_uid',
        (env_id, cutoff),
    ).fetchall():
        recent_map[r['pod_uid']] = int(r['total'] or 0)
    return recent_map


def _extract_candidates(rule, env_id, env_name, seen, payload, now, restart_deltas=None):
    mtype = rule['metric_type']
    ns_pat = rule['namespace_pattern']
    threshold = float(rule['threshold'])
    candidates = []

    if mtype == 'agent_offline':
        if seen and seen > 0:
            age = now - float(seen)
            if age >= threshold:
                candidates.append({
                    'namespace': '_cluster',
                    'resource': f'agent/{env_id}',
                    'kind': 'Agent',
                    'title': f'集群 Agent 心跳超时 ({int(age)}s)',
                    'summary': f'环境 {env_name} ({env_id}) 已超过 {int(age)} 秒未收到 Agent 心跳上报（阈值 {int(threshold)} 秒）。',
                    'detail': {'age_seconds': round(age, 1), 'threshold_seconds': threshold, 'last_seen': seen},
                })
        return candidates

    if not payload or not isinstance(payload, dict):
        return candidates

    if mtype == 'pod_not_ready':
        inc_reasons = {
            (i.get('namespace'), i.get('name')): i.get('reason', 'NotReady')
            for i in payload.get('incidents', [])
            if i.get('kind') == 'Pod'
        }
        for pod in payload.get('pods', []):
            ns = pod.get('namespace', '')
            if not matches_pattern(ns, ns_pat):
                continue
            if pod.get('phase') == 'Succeeded':
                continue
            if not pod.get('ready'):
                name = pod.get('name', '')
                reason = inc_reasons.get((ns, name), pod.get('phase') or 'NotReady')
                phase = pod.get('phase')
                restarts = pod.get('restarts', 0)
                candidates.append({
                    'namespace': ns,
                    'resource': f'Pod/{ns}/{name}',
                    'kind': 'Pod',
                    'title': f'Pod 未就绪: {name} ({reason})',
                    'summary': f'命名空间 {ns} 下 Pod {name} 当前状态为 {phase}，原因：{reason}，累计重启 {restarts} 次。',
                    'detail': pod,
                })

    elif mtype == 'pod_restarts':
        deltas = restart_deltas or {}
        for pod in payload.get('pods', []):
            ns = pod.get('namespace', '')
            if not matches_pattern(ns, ns_pat):
                continue
            if pod.get('phase') == 'Succeeded':
                continue
            uid = pod.get('uid') or (ns + '/' + pod.get('name', ''))
            inc = int(deltas.get(uid, 0))
            if inc >= threshold:
                name = pod.get('name', '')
                total = int(pod.get('restarts') or 0)
                ready = pod.get('ready')
                opt_in = pod.get('opt_in')
                candidates.append({
                    'namespace': ns,
                    'resource': f'Pod/{ns}/{name}',
                    'kind': 'Pod',
                    'title': f'Pod 近 15 分钟新增重启 {inc} 次: {name}',
                    'summary': f'命名空间 {ns} 下 Pod {name} 在最近 15 分钟内新增重启 {inc} 次（阈值 {int(threshold)} 次，历史累计 {total} 次），当前 Ready={ready}，受管授权={opt_in}。',
                    'detail': {**pod, 'recent_restarts_15m': inc},
                })

    elif mtype == 'pvc_usage':
        for vol in payload.get('volumes', []):
            ns = vol.get('namespace', '')
            name = vol.get('name', '')
            if ns == 'obserai-sandbox' and name == 'obserai-cache':
                continue
            if str(vol.get('storageClass') or '').lower() in ('local-path', 'local-storage', 'hostpath'):
                continue
            if not matches_pattern(ns, ns_pat):
                continue
            pct = float(vol.get('percent') or 0)
            if pct >= threshold:
                sc = vol.get('storageClass')
                exp = vol.get('expandable')
                candidates.append({
                    'namespace': ns,
                    'resource': f'PVC/{ns}/{name}',
                    'kind': 'PVC',
                    'title': f'PVC 使用率 {pct:.1f}%: {name}',
                    'summary': f'命名空间 {ns} 下 PVC {name} 使用率达 {pct:.2f}%（阈值 {threshold:.0f}%），StorageClass={sc}，支持扩容={exp}。',
                    'detail': {k: vol.get(k) for k in ('namespace', 'name', 'percent', 'used', 'capacity', 'storageClass', 'expandable', 'requested')},
                })

    elif mtype == 'warning_event':
        grouped = {}
        cutoff = now - WARNING_EVENT_WINDOW_SECONDS
        for ev in payload.get('warning_events', []):
            ns = ev.get('namespace', '')
            if not matches_pattern(ns, ns_pat):
                continue
            raw_ts = ev.get('last_seen') or ev.get('lastTimestamp') or ev.get('eventTime')
            ev_ts = _parse_event_ts(raw_ts)
            if ev_ts is not None and ev_ts < cutoff:
                continue
            reason = ev.get('reason') or 'Warning'
            key = (ns, reason)
            g = grouped.setdefault(key, {
                'count': 0,
                'objects': [],
                'sample_message': '',
                'latest_event_ts': 0.0,
                'latest_event_raw': '',
            })
            g['count'] += 1
            obj = ev.get('object', '')
            if obj and obj not in g['objects'] and len(g['objects']) < 6:
                g['objects'].append(obj)
            if ev_ts is not None and ev_ts >= g['latest_event_ts']:
                g['latest_event_ts'] = ev_ts
                g['latest_event_raw'] = str(raw_ts or '')
                if ev.get('message'):
                    g['sample_message'] = str(ev.get('message', ''))[:260]
            if not g['sample_message']:
                g['sample_message'] = str(ev.get('message', ''))[:260]
        for (ns, reason), info in grouped.items():
            if info['count'] >= threshold:
                objs = ', '.join(info['objects'][:4])
                cnt = info['count']
                sample = info['sample_message']
                latest_ts = info['latest_event_ts']
                latest_str = _fmt_cst(latest_ts) if latest_ts > 0 else ''
                age_sec = max(0, int(now - latest_ts)) if latest_ts > 0 else None
                time_part = f'；事件最新发生：{latest_str}' if latest_str else ''
                candidates.append({
                    'namespace': ns,
                    'resource': f'Event/{ns}/{reason}',
                    'kind': 'WarningEvent',
                    'title': f'K8s Warning 事件 {reason} ({cnt} 条，近10分钟)',
                    'summary': f'命名空间 {ns} 近 10 分钟检测到 {cnt} 条 {reason} 事件；涉及对象：{objs}{time_part}；示例：{sample}',
                    'detail': {
                        'namespace': ns,
                        'reason': reason,
                        'count': cnt,
                        'objects': info['objects'],
                        'sample_message': sample,
                        'window_seconds': WARNING_EVENT_WINDOW_SECONDS,
                        'latest_event_ts': latest_ts or None,
                        'latest_event_time': latest_str,
                        'latest_event_age_seconds': age_sec,
                    },
                })

    elif mtype == 'oom_memory':
        for inc in payload.get('incidents', []):
            if inc.get('kind') != 'Memory':
                continue
            ns = inc.get('namespace', '')
            if not matches_pattern(ns, ns_pat):
                continue
            name = inc.get('name', '')
            reason = inc.get('reason', 'OOMKilled')
            candidates.append({
                'namespace': ns,
                'resource': f'Memory/{ns}/{name}',
                'kind': 'Memory',
                'title': f'工作负载持续 OOM: {name}',
                'summary': f'命名空间 {ns} 下工作负载 {name} 触发持续 OOM 告警：{reason}。',
                'detail': inc,
            })

    elif mtype == 'node_disk_usage':
        for d in payload.get('node_disks', []):
            node = str(d.get('node') or 'unknown')
            mp = str(d.get('mountpoint') or '/')
            if not (matches_pattern('_cluster', ns_pat) or matches_pattern(node, ns_pat)):
                continue
            pct = float(d.get('percent') or 0)
            inode_pct = float(d.get('inode_percent') or 0) if d.get('inode_percent') is not None else 0.0
            peak = max(pct, inode_pct)
            if peak >= threshold:
                disk_label = '数据盘' if d.get('is_data_disk', mp != '/') else '系统盘'
                cap_gib = (float(d.get('capacity') or 0)) / (1024 ** 3)
                used_gib = (float(d.get('used') or 0)) / (1024 ** 3)
                inode_part = f'，Inode {inode_pct:.1f}%' if d.get('inode_percent') is not None else ''
                candidates.append({
                    'namespace': '_cluster',
                    'resource': f'NodeDisk/{node}{mp}',
                    'kind': 'NodeDisk',
                    'title': f'节点{disk_label}使用率 {peak:.1f}%: {node} ({mp})',
                    'summary': f'节点 {node} {disk_label} {mp} 空间使用率 {pct:.1f}%（{used_gib:.1f}/{cap_gib:.1f} GiB）{inode_part}，已达阈值 {threshold:.0f}%。',
                    'detail': d,
                })

    elif mtype == 'node_condition':
        for n in payload.get('nodes', []):
            node = str(n.get('name') or 'unknown')
            if not (matches_pattern('_cluster', ns_pat) or matches_pattern(node, ns_pat)):
                continue
            bad = []
            if not n.get('ready', True):
                bad.append('NotReady')
            if n.get('disk_pressure'):
                bad.append('DiskPressure')
            if n.get('memory_pressure'):
                bad.append('MemoryPressure')
            if n.get('pid_pressure'):
                bad.append('PIDPressure')
            if len(bad) >= threshold:
                reasons_str = ', '.join(bad)
                candidates.append({
                    'namespace': '_cluster',
                    'resource': f'Node/{node}',
                    'kind': 'Node',
                    'title': f'节点异常 ({reasons_str}): {node}',
                    'summary': f'节点 {node}（IP: {n.get("ip") or "-"}）当前异常状态：{reasons_str}。',
                    'detail': n,
                })

    elif mtype == 'collector_error':
        grouped_err = {}
        for err in payload.get('errors', []):
            src = str(err.get('source') or 'unknown')
            if not (matches_pattern('_cluster', ns_pat) or matches_pattern(src, ns_pat)):
                continue
            grouped_err[src] = str(err.get('error') or '')[:240]
        if len(grouped_err) >= threshold:
            for src, msg in grouped_err.items():
                candidates.append({
                    'namespace': '_cluster',
                    'resource': f'Collector/{src}',
                    'kind': 'Collector',
                    'title': f'Agent 采集失败: {src}',
                    'summary': f'环境 {env_name} 采集源 {src} 持续报错：{msg}',
                    'detail': {'source': src, 'error': msg},
                })

    return candidates


def evaluate_environment(c, env_id, env_name, env_status, seen, payload, hook, now=None, only_offline=False):
    now = time.time() if now is None else now
    if env_status != 'active':
        return
    restart_deltas = {} if only_offline else _record_restart_deltas(c, env_id, payload, now)
    rules = [dict(r) for r in c.execute('SELECT * FROM alert_rules WHERE enabled=1').fetchall()]
    silences = [dict(r) for r in c.execute('SELECT * FROM alert_silences WHERE active=1 AND ends_at>?', (now,)).fetchall()]

    for rule in rules:
        if only_offline and rule['metric_type'] != 'agent_offline':
            continue
        if not only_offline and rule['metric_type'] == 'agent_offline':
            candidates = []
        else:
            if rule['env_scope'] not in ('*', '') and rule['env_scope'] != env_id:
                continue
            candidates = _extract_candidates(rule, env_id, env_name, seen, payload, now, restart_deltas)

        active_ids = set()
        for cand in candidates:
            aid = _fp(rule['id'], env_id, cand['namespace'], cand['resource'])
            active_ids.add(aid)
            existing = c.execute('SELECT * FROM alerts WHERE id=?', (aid,)).fetchone()
            sil = find_matching_silence(silences, env_id, cand['namespace'], cand['resource'], rule['severity'], now)
            is_silenced = 1 if sil else 0
            sil_id = sil['id'] if sil else ''

            if existing is None or existing['status'] == 'resolved':
                first_seen = now
                status = 'firing' if rule['duration_seconds'] <= 0 else 'pending'
                fired_at = now if status == 'firing' else 0
                c.execute(
                    '''INSERT OR REPLACE INTO alerts
                    (id,rule_id,rule_name,metric_type,severity,env,env_name,namespace,resource,kind,title,summary,detail,
                     status,silenced,silence_id,first_seen,last_seen,fired_at,resolved_at,ack_at,ack_by,last_notified,notify_count)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,0,'',0,0)''',
                    (
                        aid, rule['id'], rule['name'], rule['metric_type'], rule['severity'],
                        env_id, env_name, cand['namespace'], cand['resource'], cand['kind'],
                        cand['title'], cand['summary'], json.dumps(cand['detail'], ensure_ascii=False)[:4000],
                        status, is_silenced, sil_id, first_seen, now, fired_at,
                    ),
                )
                if status == 'firing':
                    _log_history(c, aid, rule['id'], env_id, rule['severity'], cand['resource'], 'fired', cand['summary'], cand['detail'], now)
                    _maybe_notify(c, aid, rule, env_id, env_name, cand, is_silenced, hook, now, 0, 0)
            else:
                first_seen = existing['first_seen']
                status = existing['status']
                fired_at = existing['fired_at']
                last_notified = existing['last_notified']
                notify_count = existing['notify_count']

                newly_fired = False
                if status == 'pending' and (now - first_seen) >= rule['duration_seconds']:
                    status = 'firing'
                    fired_at = now
                    newly_fired = True

                c.execute(
                    '''UPDATE alerts SET rule_name=?,severity=?,env_name=?,title=?,summary=?,detail=?,
                       status=?,silenced=?,silence_id=?,last_seen=?,fired_at=? WHERE id=?''',
                    (
                        rule['name'], rule['severity'], env_name, cand['title'], cand['summary'],
                        json.dumps(cand['detail'], ensure_ascii=False)[:4000],
                        status, is_silenced, sil_id, now, fired_at, aid,
                    ),
                )
                if newly_fired:
                    _log_history(c, aid, rule['id'], env_id, rule['severity'], cand['resource'], 'fired', cand['summary'], cand['detail'], now)
                if status == 'firing':
                    _maybe_notify(c, aid, rule, env_id, env_name, cand, is_silenced, hook, now, last_notified, notify_count)

        open_rows = c.execute(
            "SELECT * FROM alerts WHERE rule_id=? AND env=? AND status IN ('pending','firing','acknowledged')",
            (rule['id'], env_id),
        ).fetchall()
        for row in open_rows:
            if row['id'] in active_ids:
                continue
            was_firing = row['status'] in ('firing', 'acknowledged')
            c.execute(
                "UPDATE alerts SET status='resolved',resolved_at=?,last_seen=? WHERE id=?",
                (now, now, row['id']),
            )
            if was_firing:
                title = row['title']
                msg = f'告警已自动恢复：{title}'
                _log_history(c, row['id'], rule['id'], env_id, row['severity'], row['resource'], 'resolved', msg, {'previous_status': row['status']}, now)
                if row['notify_count'] > 0 and rule['notify_feishu'] and not row['silenced'] and hook:
                    rid = row['id']
                    ev_id = f'alert-res/{rid}/{int(now)}'
                    enqueued = notifications.enqueue(
                        c, ev_id, env_id, env_name or env_id,
                        {
                            'id': ev_id,
                            'ts': now,
                            'action': 'alert',
                            'status': 'resolved',
                            'target': row['resource'],
                            'detail': msg,
                            'before': {'rule_name': row['rule_name'], 'severity': row['severity'], 'remediation_hint': _remediation_hint(c, env_id, row['resource'], row['namespace'], 'resolved', now, row['summary'])},
                        },
                        hook,
                    )
                    if enqueued:
                        _log_history(c, row['id'], rule['id'], env_id, row['severity'], row['resource'], 'notified', '已入队飞书恢复通知', {'event_id': ev_id}, now)


def _workload_prefix(name):
    """Extract Deployment prefix from Pod name like xthings-server-7b7d95f7fb-2tsms -> xthings-server."""
    s = str(name or '').strip()
    parts = s.split('-')
    if len(parts) >= 3 and len(parts[-1]) == 5 and len(parts[-2]) >= 8:
        return '-'.join(parts[:-2])
    if len(parts) >= 2 and len(parts[-1]) == 5:
        return '-'.join(parts[:-1])
    return s


def _remediation_hint(c, env_id, resource, namespace, status, now, summary=''):
    """Lookup recent auto-remediation actions (matching resource, workload prefix, or event summary) and cooldown/policy state."""
    action_names = getattr(notifications, 'ACTION_LABELS', {})
    ns = namespace or (str(resource).split('/')[1] if len(str(resource).split('/')) >= 3 else '')
    res_name = str(resource or '').split('/')[-1]
    prefixes = set()
    if res_name and not str(resource).startswith('Event/'):
        prefixes.add(res_name)
        prefixes.add(_workload_prefix(res_name))
    # Also extract Pod names mentioned in Event/alert summaries
    for m in re.findall(r'\b([a-z0-9][a-z0-9-]{2,}-[a-z0-9]{8,10}-[a-z0-9]{5})\b', str(summary or '')):
        prefixes.add(m)
        prefixes.add(_workload_prefix(m))
    prefixes = {p for p in prefixes if len(p) >= 3}

    # Fetch environment policy/config/payload once
    pol, cfg, ceiling_ns = {}, {}, None
    try:
        erow = c.execute('SELECT policy, config, payload FROM environments WHERE id=?', (env_id,)).fetchone()
        if erow:
            pol = json.loads(erow['policy'] or '{}')
            cfg = json.loads(erow['config'] or '{}')
            pl = json.loads(erow['payload'] or '{}')
            ceiling_ns = ((pl.get('capabilities') or {}).get('local_ceiling') or {}).get('auto_namespaces')
    except Exception:
        pass

    # 1. Check recent audit records for matching resource or same Deployment workload in same namespace
    try:
        window = 21600
        rows = c.execute(
            'SELECT ts, payload FROM audit WHERE env=? AND ts>=? ORDER BY ts DESC LIMIT 60',
            (env_id, now - window),
        ).fetchall()
        for r in rows:
            p = json.loads(r['payload'] or '{}')
            act = p.get('action', '')
            if act not in ('evict-pod', 'expand-pvc', 'cleanup-demo-cache', 'resize-memory-gitops', 'resize-memory-direct'):
                continue
            target = str(p.get('target') or '')
            before = p.get('before') or {}
            bname = str(before.get('name') or '')
            bprefix = _workload_prefix(bname) if bname else ''
            same_ns = (not ns) or (f'/{ns}/' in target) or (before.get('namespace') == ns)
            matched = False
            if resource and target == resource:
                matched = True
            elif same_ns and prefixes:
                if any(px in target or px == bname or (bprefix and px == bprefix) or (bname and bname.startswith(px + '-')) for px in prefixes):
                    matched = True
            if matched:
                tstr = datetime.datetime.fromtimestamp(r['ts'], datetime.timezone(datetime.timedelta(hours=8))).strftime('%H:%M:%S')
                concrete = notifications.describe_action(act, target, before, p.get('after') or {})
                # Also look for subsequent verify result for the same target
                verify_note = ''
                for vr in rows:
                    if vr['ts'] < r['ts']:
                        continue
                    vp = json.loads(vr['payload'] or '{}')
                    if vp.get('action') == 'verify' and str(vp.get('target') or '') == target:
                        vt = datetime.datetime.fromtimestamp(vr['ts'], datetime.timezone(datetime.timedelta(hours=8))).strftime('%H:%M:%S')
                        if vp.get('status') == 'recovered':
                            verify_note = f'；{vt} 验证新实例已拉起恢复'
                        elif vp.get('status') == 'failed':
                            verify_note = f'；{vt} 验证恢复失败（已熔断24小时）'
                        break
                if status == 'resolved':
                    return f'AI 已于 {tstr} {concrete}{verify_note}'
                if act == 'evict-pod':
                    diag_extra = ''
                    try:
                        drow = c.execute(
                            "SELECT root_cause FROM ai_diagnostics WHERE env=? AND namespace=? AND status='done' AND created>=? ORDER BY created DESC LIMIT 1",
                            (env_id, ns, now - 3600),
                        ).fetchone()
                        if drow and drow['root_cause']:
                            diag_extra = f"｜🔍 AI 根因：{drow['root_cause']}"
                    except Exception:
                        pass
                    return f'AI 已于 {tstr} {concrete}{verify_note}；但新实例仍持续异常，已停止重复重启{diag_extra}'
                cooldown = int(pol.get('cooldown_seconds') or 1800)
                remain = int(cooldown - (now - r['ts']))
                if remain > 0:
                    mins = max(1, (remain + 59) // 60)
                    return f'AI 已于 {tstr} {concrete}{verify_note}。当前处于冷却期（剩余约 {mins} 分钟），请持续观察或人工排查。'
                return f'AI 曾于 {tstr} {concrete}{verify_note}，将继续跟踪评估。'
    except Exception:
        pass

    if status == 'resolved':
        return '资源已恢复正常（自然恢复或人工处理，期间未触发自动修复动作）'

    # 2. For firing alerts without a recent action, explain auto-remediation readiness
    auto_ns = cfg.get('auto_namespaces') or []
    pol_ns = pol.get('namespaces') or []
    if pol:
        if pol.get('enabled') and ns and ns in auto_ns and ns in pol_ns:
            if ceiling_ns is not None and ns not in ceiling_ns:
                return f'⚠️ 控制台已授权 {ns}，但集群内 Agent 本地清单尚未更新（请重新执行一键命令并重启 Agent）'
            return f'已开启自动处置（命名空间 {ns} 已授权，满足观察期后将由 AI 自动评估修复）'
        if pol.get('enabled') and ns and ns not in auto_ns:
            return f'仅监测告警（命名空间 {ns} 未在自动处置授权范围内，请人工排查）'
        return '仅监测告警（当前环境未开启自动处置，请人工排查）'
    return '等待 AI 评估或人工排查'


def _maybe_notify(c, aid, rule, env_id, env_name, cand, is_silenced, hook, now, last_notified, notify_count):
    if not rule['notify_feishu'] or is_silenced or not hook:
        return
    cooldown = int(rule['cooldown_seconds'] or 0)
    should_send = (last_notified == 0) or (cooldown > 0 and (now - last_notified) >= cooldown)
    if not should_send:
        return
    ev_id = f'alert-fire/{aid}/{int(now)}'
    before_meta = {'rule_name': rule['name'], 'severity': rule['severity'], 'remediation_hint': _remediation_hint(c, env_id, cand['resource'], cand.get('namespace', ''), 'firing', now, cand.get('summary', ''))}
    if isinstance(cand.get('detail'), dict) and cand['detail'].get('latest_event_time'):
        before_meta['event_time'] = cand['detail']['latest_event_time']
    enqueued = notifications.enqueue(
        c, ev_id, env_id, env_name or env_id,
        {
            'id': ev_id,
            'ts': now,
            'action': 'alert',
            'status': 'firing',
            'target': cand['resource'],
            'detail': cand['summary'],
            'before': before_meta,
        },
        hook,
    )
    if enqueued:
        c.execute('UPDATE alerts SET last_notified=?,notify_count=notify_count+1 WHERE id=?', (now, aid))
        _log_history(c, aid, rule['id'], env_id, rule['severity'], cand['resource'], 'notified', '已入队飞书告警通知', {'event_id': ev_id}, now)


def refresh_silences(c, now=None):
    now = time.time() if now is None else now
    c.execute('UPDATE alert_silences SET active=0 WHERE active=1 AND ends_at<=?', (now,))
    silences = [dict(r) for r in c.execute('SELECT * FROM alert_silences WHERE active=1 AND ends_at>?', (now,)).fetchall()]
    open_alerts = c.execute("SELECT id,env,namespace,resource,severity FROM alerts WHERE status IN ('pending','firing','acknowledged')").fetchall()
    for a in open_alerts:
        sil = find_matching_silence(silences, a['env'], a['namespace'], a['resource'], a['severity'], now)
        c.execute('UPDATE alerts SET silenced=?,silence_id=? WHERE id=?', (1 if sil else 0, sil['id'] if sil else '', a['id']))


def evaluate_all_heartbeats(db_path, hook, lock=None):
    def _run():
        now = time.time()
        with sqlite3.connect(db_path, timeout=20) as c:
            c.row_factory = sqlite3.Row
            refresh_silences(c, now)
            envs = c.execute('SELECT id,name,status,seen,payload FROM environments').fetchall()
            for e in envs:
                try:
                    payload = json.loads(e['payload'] or '{}')
                except Exception:
                    payload = {}
                evaluate_environment(c, e['id'], e['name'] or e['id'], e['status'], e['seen'], payload, hook, now=now, only_offline=True)
    if lock:
        with lock:
            _run()
    else:
        _run()


def bootstrap_evaluate(c, hook, now=None):
    """Evaluate current snapshots for all environments once at startup so Alert Center is immediately populated."""
    now = time.time() if now is None else now
    refresh_silences(c, now)
    envs = c.execute('SELECT id,name,status,seen,payload FROM environments').fetchall()
    for e in envs:
        try:
            payload = json.loads(e['payload'] or '{}')
        except Exception:
            payload = {}
        evaluate_environment(c, e['id'], e['name'] or e['id'], e['status'], e['seen'], payload, hook, now=now, only_offline=False)
        evaluate_environment(c, e['id'], e['name'] or e['id'], e['status'], e['seen'], payload, hook, now=now, only_offline=True)


def start(db_path, hook, lock=None):
    def work():
        while True:
            time.sleep(30)
            try:
                evaluate_all_heartbeats(db_path, hook, lock)
            except Exception as exc:
                print('alert worker:', type(exc).__name__, flush=True)
    threading.Thread(target=work, name='alert-evaluator', daemon=True).start()


def alert_summary(c, env=None):
    now = time.time()
    where = 'WHERE env=?' if (env and env != 'all') else ''
    args = (env,) if (env and env != 'all') else ()
    rows = c.execute(f'SELECT status,severity,silenced,resolved_at FROM alerts {where}', args).fetchall()
    s = {'firing': 0, 'critical': 0, 'warning': 0, 'info': 0, 'acknowledged': 0, 'silenced': 0, 'resolved_24h': 0}
    for r in rows:
        if r['status'] == 'firing':
            if r['silenced']:
                s['silenced'] += 1
            else:
                s['firing'] += 1
                if r['severity'] in s:
                    s[r['severity']] += 1
        elif r['status'] == 'acknowledged':
            s['acknowledged'] += 1
        elif r['status'] == 'resolved' and r['resolved_at'] and (now - r['resolved_at']) <= 86400:
            s['resolved_24h'] += 1
    return s


def list_alerts(c, env=None, status=None, severity=None, q=None, limit=200):
    clauses = []
    args = []
    if env and env != 'all':
        clauses.append('env=?')
        args.append(env)
    if status and status != 'all':
        if status == 'active':
            clauses.append("status IN ('firing','acknowledged')")
        else:
            clauses.append('status=?')
            args.append(status)
    else:
        clauses.append("status != 'pending'")
    if severity and severity != 'all':
        clauses.append('severity=?')
        args.append(severity)
    where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
    rows = c.execute(f'SELECT * FROM alerts {where} ORDER BY fired_at DESC, last_seen DESC LIMIT ?', (*args, min(int(limit or 200), 500))).fetchall()
    items = []
    needle = (q or '').strip().lower()
    for r in rows:
        d = dict(r)
        try:
            d['detail'] = json.loads(d['detail'] or '{}')
        except Exception:
            d['detail'] = {}
        if needle:
            hay = ' '.join(str(d.get(k, '')) for k in ('title', 'summary', 'resource', 'namespace', 'rule_name', 'env')).lower()
            if needle not in hay:
                continue
        items.append(d)
    items.sort(key=lambda x: (0 if x['status'] == 'firing' and not x['silenced'] else (1 if x['status'] == 'acknowledged' else (2 if x['silenced'] else 3)), SEVERITY_ORDER.get(x['severity'], 9), -(x['fired_at'] or x['last_seen'])))
    return items


def ack_alert(c, alert_id, actor='admin'):
    row = c.execute('SELECT * FROM alerts WHERE id=?', (alert_id,)).fetchone()
    if not row:
        return None
    now = time.time()
    title = row['title']
    c.execute("UPDATE alerts SET status='acknowledged',ack_at=?,ack_by=? WHERE id=?", (now, actor, alert_id))
    _log_history(c, alert_id, row['rule_id'], row['env'], row['severity'], row['resource'], 'acknowledged', f'管理员 {actor} 已确认告警：{title}', {'actor': actor}, now)
    return dict(c.execute('SELECT * FROM alerts WHERE id=?', (alert_id,)).fetchone())


def resolve_alert(c, alert_id, actor='admin'):
    row = c.execute('SELECT * FROM alerts WHERE id=?', (alert_id,)).fetchone()
    if not row:
        return None
    now = time.time()
    title = row['title']
    c.execute("UPDATE alerts SET status='resolved',resolved_at=? WHERE id=?", (now, alert_id))
    _log_history(c, alert_id, row['rule_id'], row['env'], row['severity'], row['resource'], 'resolved', f'管理员 {actor} 手动标记恢复：{title}', {'actor': actor}, now)
    return dict(c.execute('SELECT * FROM alerts WHERE id=?', (alert_id,)).fetchone())


def list_rules(c):
    return [dict(r) for r in c.execute('SELECT * FROM alert_rules ORDER BY created ASC, id ASC').fetchall()]


def upsert_rule(c, data):
    name = str(data.get('name', '')).strip()[:120]
    if not name:
        raise ValueError('规则名称不能为空')
    metric_type = str(data.get('metric_type', '')).strip()
    if metric_type not in METRIC_TYPES:
        raise ValueError('不支持的指标类型：' + metric_type)
    severity = str(data.get('severity', 'warning')).strip()
    if severity not in SEVERITIES:
        raise ValueError('无效的告警级别')
    env_scope = str(data.get('env_scope', '*')).strip()[:64] or '*'
    ns_pat = str(data.get('namespace_pattern', '*')).strip()[:200] or '*'
    threshold = float(data.get('threshold', 1))
    if threshold < 0 or threshold > 1e6:
        raise ValueError('阈值超出有效范围')
    duration = int(data.get('duration_seconds', 0))
    if not 0 <= duration <= 86400:
        raise ValueError('持续时间需在 0~86400 秒之间')
    cooldown = int(data.get('cooldown_seconds', 1800))
    if not 0 <= cooldown <= 604800:
        raise ValueError('重复通知冷却期需在 0~604800 秒之间')
    notify_feishu = 1 if data.get('notify_feishu', True) else 0
    enabled = 1 if data.get('enabled', True) else 0
    description = str(data.get('description', '')).strip()[:400]
    now = time.time()
    rid = str(data.get('id', '')).strip()
    if rid:
        if not re.fullmatch(r'[a-zA-Z0-9_-]{3,64}', rid):
            raise ValueError('规则 ID 格式无效')
        existing = c.execute('SELECT created FROM alert_rules WHERE id=?', (rid,)).fetchone()
        created = existing['created'] if existing else now
    else:
        rid = 'rule-' + uuid.uuid4().hex[:10]
        created = now
    c.execute(
        '''INSERT OR REPLACE INTO alert_rules
        (id,name,metric_type,severity,env_scope,namespace_pattern,threshold,duration_seconds,cooldown_seconds,notify_feishu,enabled,description,created,updated)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
        (rid, name, metric_type, severity, env_scope, ns_pat, threshold, duration, cooldown, notify_feishu, enabled, description, created, now),
    )
    return dict(c.execute('SELECT * FROM alert_rules WHERE id=?', (rid,)).fetchone())


def toggle_rule(c, rule_id, enabled=None):
    row = c.execute('SELECT * FROM alert_rules WHERE id=?', (rule_id,)).fetchone()
    if not row:
        return None
    new_val = (1 if enabled else 0) if enabled is not None else (0 if row['enabled'] else 1)
    c.execute('UPDATE alert_rules SET enabled=?,updated=? WHERE id=?', (new_val, time.time(), rule_id))
    return dict(c.execute('SELECT * FROM alert_rules WHERE id=?', (rule_id,)).fetchone())


def delete_rule(c, rule_id):
    return c.execute('DELETE FROM alert_rules WHERE id=?', (rule_id,)).rowcount > 0


def list_silences(c):
    now = time.time()
    refresh_silences(c, now)
    rows = [dict(r) for r in c.execute('SELECT * FROM alert_silences ORDER BY active DESC, ends_at DESC LIMIT 100').fetchall()]
    for r in rows:
        r['expired'] = (not r['active']) or (r['ends_at'] <= now)
    return rows


def create_silence(c, data, actor='admin'):
    name = str(data.get('name', '')).strip()[:120] or '临时静默'
    env_scope = str(data.get('env_scope', '*')).strip()[:64] or '*'
    ns_pat = str(data.get('namespace_pattern', '*')).strip()[:200] or '*'
    res_pat = str(data.get('resource_pattern', '*')).strip()[:200] or '*'
    severity = str(data.get('severity', '*')).strip() or '*'
    if severity != '*' and severity not in SEVERITIES:
        raise ValueError('无效的静默级别')
    now = time.time()
    duration_minutes = float(data.get('duration_minutes', 60))
    if not 1 <= duration_minutes <= 43200:
        raise ValueError('静默时长需在 1 分钟至 30 天之间')
    starts_at = float(data.get('starts_at') or now)
    ends_at = starts_at + duration_minutes * 60
    reason = str(data.get('reason', '')).strip()[:300]
    sid = 'sil-' + uuid.uuid4().hex[:10]
    c.execute(
        '''INSERT INTO alert_silences
        (id,name,env_scope,namespace_pattern,resource_pattern,severity,starts_at,ends_at,reason,created_by,created,active)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,1)''',
        (sid, name, env_scope, ns_pat, res_pat, severity, starts_at, ends_at, reason, actor, now),
    )
    refresh_silences(c, now)
    return dict(c.execute('SELECT * FROM alert_silences WHERE id=?', (sid,)).fetchone())


def expire_silence(c, silence_id):
    now = time.time()
    changed = c.execute('UPDATE alert_silences SET active=0,ends_at=min(ends_at,?) WHERE id=?', (now, silence_id)).rowcount > 0
    if changed:
        refresh_silences(c, now)
    return changed


def list_history(c, env=None, event_type=None, limit=200):
    clauses = []
    args = []
    if env and env != 'all':
        clauses.append('env=?')
        args.append(env)
    if event_type and event_type != 'all':
        clauses.append('event_type=?')
        args.append(event_type)
    where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
    rows = c.execute(f'SELECT * FROM alert_history {where} ORDER BY ts DESC LIMIT ?', (*args, min(int(limit or 200), 500))).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d['detail'] = json.loads(d['detail'] or '{}')
        except Exception:
            d['detail'] = {}
        out.append(d)
    return out


def send_test_alert(c, env_id, env_name, hook):
    now = time.time()
    ev_id = 'alert-test/' + uuid.uuid4().hex[:12]
    msg = '这是一条来自 ObserAI v2 告警中心的飞书测试告警，用于验证告警推送通道是否正常工作。'
    enqueued = False
    if hook:
        enqueued = notifications.enqueue(
            c, ev_id, env_id, env_name or env_id,
            {
                'id': ev_id,
                'ts': now,
                'action': 'alert',
                'status': 'test',
                'target': 'AlertCenter/test-webhook',
                'detail': msg,
                'before': {'rule_name': '通道连通性测试', 'severity': 'info'},
            },
            hook,
        )
    _log_history(c, ev_id, 'test', env_id, 'info', 'AlertCenter/test-webhook', 'test', msg if enqueued else '已记录测试（未配置 FEISHU_WEBHOOK_URL）', {'enqueued': enqueued}, now)
    return {'enqueued': enqueued, 'event_id': ev_id, 'webhook_configured': bool(hook)}
