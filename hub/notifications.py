"""Durable Feishu notifications for both alerts and auto-remediation actions."""
import datetime, json, os, re, sqlite3, threading, time, urllib.request

HOOK_PATTERN = re.compile(r'https://open\.feishu\.cn/open-apis/bot/v2/hook/[a-zA-Z0-9-]+')
ALLOWED = {
    ('evict-pod', 'executed'),
    ('expand-pvc', 'executed'),
    ('cleanup-demo-cache', 'executed'),
    ('resize-memory-gitops', 'executed'),
    ('resize-memory-direct', 'executed'),
    ('execute', 'blocked'),
    ('verify', 'recovered'),
    ('verify', 'failed'),
    ('alert', 'firing'),
    ('alert', 'resolved'),
    ('alert', 'test'),
    ('ai-diagnose', 'diagnosed'),
}

SEVERITY_LABELS = {
    'critical': '🔴 严重告警 (Critical)',
    'warning': '🟠 警告告警 (Warning)',
    'info': '🔵 提示信息 (Info)',
}


def init(c):
    c.execute('''CREATE TABLE IF NOT EXISTS notification_outbox(
        id TEXT PRIMARY KEY,env TEXT,payload TEXT,status TEXT DEFAULT 'pending',
        attempts INTEGER DEFAULT 0,next_attempt REAL DEFAULT 0,created REAL,sent REAL,last_error TEXT DEFAULT '')''')
    c.execute('CREATE INDEX IF NOT EXISTS notification_due ON notification_outbox(status,next_attempt)')


def enqueue(c, event_id, env, name, event, hook):
    if not hook or (event.get('action'), event.get('status')) not in ALLOWED:
        return False
    c.execute(
        'INSERT OR IGNORE INTO notification_outbox(id,env,payload,created) VALUES(?,?,?,?)',
        (event_id, env, json.dumps({'environment': env, 'name': name, 'event': event}, ensure_ascii=False), time.time()),
    )
    return True


def list_outbox(c, env=None, limit=100):
    limit = max(1, min(int(limit or 100), 300))
    if env and env != 'all':
        rows = c.execute(
            'SELECT id,env,payload,status,attempts,next_attempt,created,sent,last_error FROM notification_outbox WHERE env=? ORDER BY created DESC LIMIT ?',
            (env, limit),
        ).fetchall()
    else:
        rows = c.execute(
            'SELECT id,env,payload,status,attempts,next_attempt,created,sent,last_error FROM notification_outbox ORDER BY created DESC LIMIT ?',
            (limit,),
        ).fetchall()
    out = []
    for r in rows:
        try:
            p = json.loads(r['payload'] or '{}')
        except Exception:
            p = {}
        ev = p.get('event') or {}
        out.append({
            'id': r['id'],
            'env': r['env'],
            'env_name': p.get('name', r['env']),
            'action': ev.get('action', ''),
            'status': r['status'],
            'event_status': ev.get('status', ''),
            'target': ev.get('target', ''),
            'detail': str(ev.get('detail', ''))[:300],
            'attempts': r['attempts'],
            'created': r['created'],
            'sent': r['sent'],
            'last_error': r['last_error'],
        })
    return out


ACTION_LABELS = {
    'resize-memory-direct': '直接调整已授权非GitOps服务内存',
    'resize-memory-gitops': 'GitOps 调整内存并定向同步',
    'evict-pod': '重建异常 Pod（Eviction）',
    'expand-pvc': 'PVC 自动扩容',
    'cleanup-demo-cache': '清理专用测试缓存',
    'execute': '执行自动修复',
    'verify': '验证恢复结果',
}


def describe_action(action_key, target, before=None, after=None):
    """Return a concrete, human-readable description of what the AI actually did."""
    before = before or {}
    after = after or {}
    t = str(target or '')
    ns = before.get('namespace') or (t.split('/')[1] if len(t.split('/')) >= 3 else '')
    bname = before.get('name') or ''
    full_name = f'{ns}/{bname}' if (ns and bname) else (bname or t)

    if action_key == 'evict-pod':
        return f'调用 K8s Eviction 接口驱逐并删除异常 Pod {full_name}，触发 Deployment 自动重建新 Pod'
    if action_key == 'expand-pvc':
        req = before.get('requested')
        tgt = after.get('target_size')
        if req and tgt:
            return f'修改 PVC {full_name} 容量规格，从 {req} 扩容至 {tgt}'
        if tgt:
            return f'修改 PVC {full_name} 容量规格，扩容至 {tgt}'
        return f'为 PVC {full_name} 执行存储容量扩容'
    if action_key == 'resize-memory-gitops':
        commit = after.get('git_commit')
        suffix = f'（Git 提交 {commit}）' if commit else ''
        return f'通过 GitOps 修改 {full_name} 的容器内存上限配置并触发同步{suffix}'
    if action_key == 'resize-memory-direct':
        return f'直接 Patch 调整工作负载 {full_name} 的容器内存上限并滚动更新'
    if action_key == 'cleanup-demo-cache':
        return f'清理沙箱缓存 {full_name} 内的临时测试文件以释放空间'
    if action_key == 'verify':
        if after.get('ready') is True:
            uid = after.get('uid', '')
            return f'复检 {full_name}：新 Pod 已启动并就绪' + (f'（UID={uid}）' if uid else '')
        if 'usage_percent' in after:
            return f'复检 {full_name}：当前使用率已降至 {after["usage_percent"]}%'
        if 'percent' in after:
            return f'复检 {full_name}：当前使用率 {after["percent"]}%'
        return f'对 {full_name} 执行修复后的健康恢复验证'
    return ACTION_LABELS.get(action_key, str(action_key))


def _describe_problem(before, action_key, detail):
    parts = []
    if before.get('reason'):
        parts.append(str(before['reason']))
    if before.get('phase') and before.get('phase') not in str(before.get('reason', '')):
        parts.append(f"状态={before['phase']}")
    if before.get('restarts') is not None:
        parts.append(f"累计重启 {before['restarts']} 次")
    if before.get('percent') is not None:
        parts.append(f"使用率 {before['percent']}%")
    if before.get('requested'):
        parts.append(f"原申请容量 {before['requested']}")
    if parts:
        return '；'.join(parts)
    if action_key == 'evict-pod':
        return 'Pod 持续异常未就绪'
    if action_key == 'expand-pvc':
        return 'PVC 存储容量接近上限'
    if action_key in ('resize-memory-direct', 'resize-memory-gitops'):
        return '容器持续 OOM 内存不足'
    if action_key == 'cleanup-demo-cache':
        return '沙箱缓存使用率超过阈值'
    return str(detail or '检测到集群资源异常')[:200]


def message(row, console):
    data = json.loads(row['payload'])
    e = data['event']
    status = e.get('status')
    stamp = datetime.datetime.fromtimestamp(
        e.get('ts', row['created']), datetime.timezone(datetime.timedelta(hours=8))
    ).strftime('%Y-%m-%d %H:%M:%S UTC+8')

    if e.get('action') == 'ai-diagnose':
        before = e.get('before') or {}
        after = e.get('after') or {}
        reason_parts = []
        if before.get('reason'):
            reason_parts.append(str(before['reason']))
        if before.get('restarts') is not None:
            reason_parts.append(f"累计重启 {before['restarts']} 次")
        if before.get('exit_code') is not None:
            ec = f"退出码 {before['exit_code']}"
            if before.get('term_reason'):
                ec += f" ({before['term_reason']})"
            reason_parts.append(ec)
        restart_tip = '重启可能有助于临时恢复' if after.get('restart_helpful') else '单纯重启无法根治，建议人工排查'
        lines = [
            '🔍 ObserAI 故障根因分析',
            '环境：' + str(data['name']) + ' (' + str(data['environment']) + ')',
            '资源：' + str(e.get('target', '')),
            '异常现象：' + ('；'.join(reason_parts) if reason_parts else 'Pod 持续异常'),
        ]
        if after.get('error_spike_summary'):
            lines.append('📈 日志突增：' + str(after['error_spike_summary']))
        if after.get('recent_change_summary'):
            lines.append('🚀 关联变更：' + str(after['recent_change_summary']))
        lines.extend([
            '📌 AI 根因分析：' + str(after.get('root_cause') or e.get('detail', '')),
            '💡 处理建议：' + str(after.get('suggestion') or '请结合日志排查'),
        ])
        if after.get('rollback_cmd'):
            lines.append('⏪ 建议回滚：' + str(after['rollback_cmd']))
        trace = after.get('investigation_trace') if isinstance(after.get('investigation_trace'), dict) else None
        if trace and trace.get('matched_runbooks'):
            rb_titles = [str(r.get('title') or r.get('id')) for r in trace['matched_runbooks'][:2] if isinstance(r, dict)]
            if rb_titles:
                lines.append('📚 命中 SOP：' + '；'.join(rb_titles))
        lines.append('🔁 重启评估：' + restart_tip)
        if after.get('log_tail'):
            lines.append('📄 关键日志摘录：\n' + str(after['log_tail'])[:450])
        elif not after.get('has_logs'):
            lines.append('⚠️ 注：当前 Agent 尚未开启日志读取权限，以上基于 K8s 事件分析；更新 Agent 清单后可自动读取崩溃日志。')
        if after.get('model'):
            lines.append('🤖 分析模型：' + str(after['model']))
        lines.extend([
            '时间：' + stamp,
            '事件编号：' + row['id'],
            '控制台：' + console.rstrip('/') + '/#ai',
        ])
        return {'msg_type': 'text', 'content': {'text': '\n'.join(lines)}}

    if e.get('action') == 'alert':
        before = e.get('before') or {}
        severity = before.get('severity', 'warning')
        if status == 'resolved':
            header = '🟢 ObserAI 告警恢复通知'
        elif status == 'test':
            header = '🧪 ObserAI 告警通道测试'
        else:
            header = '🚨 ObserAI 异常告警通知'
        rule_name = str(before.get('rule_name') or e.get('target', ''))
        detail_txt = str(e.get('detail', ''))[:600]
        problem_txt = f'[{rule_name}] {detail_txt}' if rule_name and rule_name not in detail_txt else detail_txt

        remediation_hint = before.get('remediation_hint')
        if not remediation_hint:
            if status == 'resolved':
                remediation_hint = '资源已恢复正常'
            elif status == 'test':
                remediation_hint = '通道测试，无需处理'
            else:
                remediation_hint = '等待 AI 评估或人工排查'

        lines = [
            header,
            '级别：' + ('已恢复' if status == 'resolved' else SEVERITY_LABELS.get(severity, severity)),
            '环境：' + str(data['name']) + ' (' + str(data['environment']) + ')',
            '资源：' + str(e.get('target', '')),
            '📌 发现问题：' + problem_txt,
            '🛠️ AI 处理：' + str(remediation_hint),
        ]
        if status != 'resolved' and before.get('event_time'):
            lines.append('事件时间：' + str(before['event_time']))
        lines.extend([
            '时间：' + stamp,
            '事件编号：' + row['id'],
            '告警中心：' + console.rstrip('/') + '/#alerts',
        ])
        return {'msg_type': 'text', 'content': {'text': '\n'.join(lines)}}

    label = {
        'executed': '⏳ 修复动作已提交 · 等待恢复验证',
        'recovered': '✅ 恢复验证成功',
        'blocked': '⛔ 修复动作被拒绝 / 执行失败',
        'failed': '❌ 恢复验证超时 · 已熔断24小时',
    }.get(status, str(status))
    action_key = e.get('action')
    before = e.get('before') or {}
    after = e.get('after') or {}

    problem_desc = _describe_problem(before, action_key, e.get('detail', ''))
    concrete_op = describe_action(action_key, e.get('target', ''), before, after)

    result_parts = []
    if after.get('ready') is True:
        result_parts.append('新 Pod 已 Ready' + (f" (UID={after.get('uid', '')})" if after.get('uid') else ''))
    if 'usage_percent' in after:
        result_parts.append(f"当前使用率 {after['usage_percent']}%")
    elif 'percent' in after and status == 'recovered':
        result_parts.append(f"当前使用率 {after['percent']}%")
    if status == 'executed' and not result_parts:
        result_parts.append('动作已执行，正在观测新实例是否恢复（恢复后另行通知）')
    elif status == 'recovered' and not result_parts:
        result_parts.append('后续采集已确认资源恢复正常')
    elif status == 'failed' and not result_parts:
        result_parts.append('观察期内未恢复，已自动熔断 24 小时，请人工介入')
    elif status == 'blocked' and not result_parts:
        result_parts.append('未执行修复动作，请结合说明人工确认')

    lines = [
        '🤖 ObserAI 自动处置通知',
        '状态：' + str(label),
        '环境：' + str(data['name']) + ' (' + str(data['environment']) + ')',
        '资源：' + str(e.get('target', '')) + ((' / ' + str(before['name'])) if before.get('name') else ''),
        '📌 发现问题：' + problem_desc,
        '🛠️ 具体操作：' + concrete_op,
        '📊 处理结果：' + '；'.join(result_parts),
    ]
    if after.get('ai_model'):
        conf = f"（置信度 {after['confidence']}）" if after.get('confidence') is not None else ''
        lines.append(f"🤖 决策模型：{after['ai_model']}{conf}")
    lines.extend([
        '时间：' + stamp,
        '事件编号：' + row['id'],
        '控制台：' + console,
    ])
    return {'msg_type': 'text', 'content': {'text': '\n'.join(lines)}}

def deliver(hook, payload):
    if not HOOK_PATTERN.fullmatch(hook):
        raise ValueError('invalid webhook configuration')
    req = urllib.request.Request(
        hook,
        data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={'Content-Type': 'application/json'},
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        result = json.load(response)
    code = result.get('code', result.get('StatusCode'))
    if type(code) is not int or code != 0:
        raise ValueError('Feishu rejected message: code=' + str(code)[:30])


def process_one(db_path, hook, console, send=deliver, now=None):
    now = time.time() if now is None else now
    with sqlite3.connect(db_path, timeout=20) as c:
        c.row_factory = sqlite3.Row
        row = c.execute(
            "SELECT * FROM notification_outbox WHERE status='pending' AND next_attempt<=? ORDER BY created,id LIMIT 1",
            (now,),
        ).fetchone()
    if row is None:
        return False
    try:
        send(hook, message(row, console))
    except Exception as exc:
        # Exception text from HTTP clients may contain the secret URL. Persist only type/code.
        error = type(exc).__name__ + (' HTTP ' + str(exc.code) if hasattr(exc, 'code') else '')
        attempts = row['attempts'] + 1
        delay = min(3600, 15 * (2 ** min(attempts - 1, 8)))
        with sqlite3.connect(db_path, timeout=20) as c:
            c.execute(
                'UPDATE notification_outbox SET attempts=?,next_attempt=?,last_error=? WHERE id=?',
                (attempts, now + delay, error, row['id']),
            )
    else:
        with sqlite3.connect(db_path, timeout=20) as c:
            c.execute(
                "UPDATE notification_outbox SET status='sent',sent=?,attempts=attempts+1,last_error='' WHERE id=?",
                (time.time(), row['id']),
            )
    return True


def start(db_path, hook, console):
    if not hook:
        return
    if not HOOK_PATTERN.fullmatch(hook):
        raise ValueError('Invalid FEISHU_WEBHOOK_URL')

    def work():
        while True:
            try:
                processed = process_one(db_path, hook, console)
            except Exception as exc:
                print('notification worker:', type(exc).__name__, flush=True)
                processed = False
            time.sleep(1 if processed else 3)

    threading.Thread(target=work, name='feishu-notifier', daemon=True).start()
