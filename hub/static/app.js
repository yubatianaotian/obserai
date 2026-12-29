const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];

const VIEW_META = {
  alerts: ['实时告警中心', '统一收敛 Pod 异常、频繁重启、PVC 容量、Warning 事件与 Agent 失联告警，支持确认、静默与飞书推送。'],
  rules: ['告警规则配置', '管理异常检测阈值、持续观察期、重复通知冷却及飞书推送开关。'],
  silences: ['告警静默配置', '按环境、命名空间、资源名称或级别设置临时维护静默窗口。'],
  history: ['告警历史与通知', '查看告警触发/恢复/确认全链路记录，以及飞书通知投递状态。'],
  overview: ['环境概览', '查看已接入 K8s 集群的在线状态、资源规模与接入管理。'],
  workloads: ['工作负载与存储', '查看当前环境的异常/重启 Pod、K8s Warning 事件与 PVC 容量水位。'],
  ai: ['AI 决策与运维助手', '查看模型审批记录、长期运维记忆，并结合实时告警与证据进行问答。'],
  remediation: ['自愈策略与审计', '管理授权范围内的自动恢复策略与执行验证审计日志。'],
};

const METRIC_LABELS = {
  pod_not_ready: 'Pod 未就绪',
  pod_restarts: 'Pod 15分钟新增重启',
  pvc_usage: 'PVC 使用率 (%)',
  node_disk_usage: '节点磁盘/数据盘 (%)',
  node_condition: '节点状态异常',
  collector_error: 'Agent 采集报错',
  warning_event: 'Warning 事件数',
  agent_offline: 'Agent 失联 (秒)',
  oom_memory: '持续 OOM',
};

const SEV_LABELS = { critical: '严重', warning: '警告', info: '提示' };
const STATUS_LABELS = { firing: '触发中', acknowledged: '已确认', resolved: '已恢复', pending: '观察中' };
const EVENT_LABELS = { fired: '告警触发', resolved: '告警恢复', acknowledged: '已确认', notified: '飞书已入队', test: '通道测试' };

let appState = null;
let selectedEnv = 'all';
let currentView = 'alerts';
let cachedAlerts = [];
let cachedRules = [];
let cachedHistory = [];

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtAgo(ts) {
  if (!ts) return '从未';
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diff < 60) return `${diff}秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
  return `${Math.floor(diff / 86400)}天前`;
}

let toastTimer = null;
function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3600);
}

async function api(url, body = null) {
  const opts = body !== null
    ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : { method: 'GET' };
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function activeEnvObj() {
  if (!appState || !appState.environments.length) return null;
  if (selectedEnv === 'all') return appState.environments[0];
  return appState.environments.find((e) => e.id === selectedEnv) || appState.environments[0];
}

function switchView(view) {
  if (!VIEW_META[view]) view = 'alerts';
  currentView = view;
  $$('.view').forEach((s) => (s.hidden = s.id !== 'view-' + view));
  $$('#sidebarNav a').forEach((a) => {
    const active = a.dataset.view === view;
    a.classList.toggle('active', active);
    if (active) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
  $('#pageTitle').textContent = VIEW_META[view][0];
  $('#pageDesc').textContent = VIEW_META[view][1];
  loadCurrentView();
}

async function refreshGlobalState() {
  appState = await api('/api/state');
  const sel = $('#globalEnvSelect');
  const prev = selectedEnv;
  const opts = ['<option value="all">全部环境</option>'].concat(
    appState.environments.map((e) => `<option value="${esc(e.id)}">${esc(e.name || e.id)} (${e.online ? '在线' : '离线'})</option>`)
  );
  sel.innerHTML = opts.join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
  selectedEnv = sel.value;

  const s = appState.alert_summary || {};
  const firingCount = s.firing || 0;
  const badge = $('#navAlertBadge');
  badge.textContent = firingCount;
  badge.classList.toggle('zero', firingCount === 0);

  $('#webhookStatus').textContent = appState.webhook_configured ? '飞书通知：已配置 ✓' : '飞书通知：未配置 Webhook';
  $('#lastRefresh').textContent = '上次同步：' + fmtTime(Date.now() / 1000).slice(11);
}

async function loadCurrentView() {
  try {
    if (!appState) await refreshGlobalState();
    if (currentView === 'alerts') await loadAlerts();
    else if (currentView === 'rules') await loadRules();
    else if (currentView === 'silences') await loadSilences();
    else if (currentView === 'history') await loadHistory();
    else if (currentView === 'overview') renderOverview();
    else if (currentView === 'workloads') renderWorkloads();
    else if (currentView === 'ai') await renderAI();
    else if (currentView === 'remediation') renderRemediation();
  } catch (err) {
    toast('加载失败：' + err.message);
  }
}

/* --- 1. Alerts --- */
async function loadAlerts() {
  const status = $('#filterAlertStatus').value;
  const severity = $('#filterAlertSeverity').value;
  const q = $('#filterAlertSearch').value.trim();
  const qs = new URLSearchParams({ env: selectedEnv, status, severity, q });
  const data = await api('/api/alerts?' + qs.toString());
  cachedAlerts = data.alerts || [];
  const s = data.summary || {};

  $('#alertKpis').innerHTML = `
    <div class="kpi-card critical"><div class="kpi-label">严重告警 (Critical)</div><div class="kpi-value">${s.critical || 0}</div><div class="kpi-sub">未静默触发中</div></div>
    <div class="kpi-card warning"><div class="kpi-label">警告告警 (Warning)</div><div class="kpi-value">${s.warning || 0}</div><div class="kpi-sub">未静默触发中</div></div>
    <div class="kpi-card info"><div class="kpi-label">已确认 (Ack)</div><div class="kpi-value">${s.acknowledged || 0}</div><div class="kpi-sub">人工跟进中</div></div>
    <div class="kpi-card"><div class="kpi-label">静默中 (Silenced)</div><div class="kpi-value">${s.silenced || 0}</div><div class="kpi-sub">已抑制飞书推送</div></div>
    <div class="kpi-card ok"><div class="kpi-label">24h 已恢复</div><div class="kpi-value">${s.resolved_24h || 0}</div><div class="kpi-sub">自动/手动恢复</div></div>
  `;

  const body = $('#alertsTableBody');
  if (!cachedAlerts.length) {
    body.innerHTML = '<tr><td colspan="7" class="empty-row">当前筛选条件下暂无告警 🎉</td></tr>';
    return;
  }
  body.innerHTML = cachedAlerts.map((a) => `
    <tr>
      <td>
        <div style="display:flex;flex-direction:column;gap:4px;">
          <span class="badge ${esc(a.severity)}">${esc(SEV_LABELS[a.severity] || a.severity)}</span>
          <span class="badge ${a.silenced ? 'silenced' : esc(a.status)}">${a.silenced ? '静默中' : esc(STATUS_LABELS[a.status] || a.status)}</span>
        </div>
      </td>
      <td>
        <div><strong>${esc(a.env)}</strong></div>
        <div class="muted">${esc(a.namespace)}</div>
      </td>
      <td>
        <div><strong>${esc(a.title)}</strong></div>
        <div class="muted" style="max-width:420px;">${esc(a.summary)}</div>
        <div class="muted" style="margin-top:2px;"><code>${esc(a.resource)}</code></div>
      </td>
      <td>${esc(a.rule_name)}</td>
      <td style="white-space:nowrap;">
        <div>首：${esc(fmtAgo(a.first_seen))}</div>
        <div class="muted">近：${esc(fmtAgo(a.last_seen))}</div>
      </td>
      <td>
        ${a.notify_count > 0 ? `<span class="badge ok">已推 ${a.notify_count} 次</span>` : '<span class="badge muted">未推送</span>'}
      </td>
      <td style="white-space:nowrap;">
        <div style="display:flex;gap:5px;flex-wrap:wrap;">
          <button class="secondary sm" data-alert-detail="${esc(a.id)}">详情</button>
          ${a.status === 'firing' ? `<button class="secondary sm" data-alert-ack="${esc(a.id)}">确认</button>` : ''}
          ${a.status !== 'resolved' ? `<button class="secondary sm" data-alert-silence="${esc(a.id)}">静默</button>` : ''}
          ${a.status !== 'resolved' ? `<button class="danger sm" data-alert-resolve="${esc(a.id)}">恢复</button>` : ''}
        </div>
      </td>
    </tr>
  `).join('');

  body.querySelectorAll('[data-alert-detail]').forEach((b) => (b.onclick = () => {
    const a = cachedAlerts.find((x) => x.id === b.dataset.alertDetail);
    if (!a) return;
    $('#alertDetailTitle').textContent = a.title;
    $('#alertDetailBody').textContent = JSON.stringify(a, null, 2);
    $('#alertDetailDialog').showModal();
  }));
  body.querySelectorAll('[data-alert-ack]').forEach((b) => (b.onclick = async () => {
    try { await api(`/api/alerts/${b.dataset.alertAck}/ack`, {}); toast('告警已确认'); await refreshAll(); } catch (e) { toast(e.message); }
  }));
  body.querySelectorAll('[data-alert-resolve]').forEach((b) => (b.onclick = async () => {
    if (!confirm('手动将该告警标记为已恢复？')) return;
    try { await api(`/api/alerts/${b.dataset.alertResolve}/resolve`, {}); toast('告警已标记恢复'); await refreshAll(); } catch (e) { toast(e.message); }
  }));
  body.querySelectorAll('[data-alert-silence]').forEach((b) => (b.onclick = () => {
    const a = cachedAlerts.find((x) => x.id === b.dataset.alertSilence);
    if (!a) return;
    const f = $('#silenceForm');
    f.reset();
    f.elements.name.value = `静默: ${a.resource}`;
    f.elements.env_scope.value = a.env;
    f.elements.namespace_pattern.value = a.namespace || '*';
    f.elements.resource_pattern.value = a.resource;
    f.elements.severity.value = a.severity;
    f.elements.duration_minutes.value = '120';
    f.elements.reason.value = `来自告警中心快速静默 (${a.title})`;
    $('#silenceDialog').showModal();
  }));
}

/* --- 2. Alert Rules --- */
async function loadRules() {
  const data = await api('/api/alert-rules');
  cachedRules = data.rules || [];
  const body = $('#rulesTableBody');
  if (!cachedRules.length) {
    body.innerHTML = '<tr><td colspan="8" class="empty-row">暂无告警规则</td></tr>';
    return;
  }
  body.innerHTML = cachedRules.map((r) => `
    <tr>
      <td><span class="badge ${r.enabled ? 'ok' : 'muted'}">${r.enabled ? '已启用' : '已停用'}</span></td>
      <td>
        <div><strong>${esc(r.name)}</strong></div>
        <div class="muted">${esc(r.description)}</div>
      </td>
      <td><code>${esc(METRIC_LABELS[r.metric_type] || r.metric_type)}</code></td>
      <td><span class="badge ${esc(r.severity)}">${esc(SEV_LABELS[r.severity] || r.severity)}</span></td>
      <td>
        <div>环境：<code>${esc(r.env_scope)}</code></div>
        <div class="muted">NS：<code>${esc(r.namespace_pattern)}</code></div>
      </td>
      <td style="white-space:nowrap;">
        阈值 ≥ <strong>${esc(r.threshold)}</strong><br>
        <span class="muted">持续 ${r.duration_seconds}s / 冷却 ${r.cooldown_seconds}s</span>
      </td>
      <td><span class="badge ${r.notify_feishu ? 'info' : 'muted'}">${r.notify_feishu ? '推送飞书' : '仅控制台'}</span></td>
      <td style="white-space:nowrap;">
        <div style="display:flex;gap:5px;">
          <button class="secondary sm" data-rule-edit="${esc(r.id)}">编辑</button>
          <button class="secondary sm" data-rule-toggle="${esc(r.id)}">${r.enabled ? '停用' : '启用'}</button>
          <button class="danger sm" data-rule-del="${esc(r.id)}">删除</button>
        </div>
      </td>
    </tr>
  `).join('');

  body.querySelectorAll('[data-rule-edit]').forEach((b) => (b.onclick = () => {
    const r = cachedRules.find((x) => x.id === b.dataset.ruleEdit);
    if (!r) return;
    const f = $('#ruleForm');
    $('#ruleDialogTitle').textContent = '编辑告警规则';
    f.elements.id.value = r.id;
    f.elements.name.value = r.name;
    f.elements.metric_type.value = r.metric_type;
    f.elements.severity.value = r.severity;
    f.elements.env_scope.value = r.env_scope;
    f.elements.namespace_pattern.value = r.namespace_pattern;
    f.elements.threshold.value = r.threshold;
    f.elements.duration_seconds.value = r.duration_seconds;
    f.elements.cooldown_seconds.value = r.cooldown_seconds;
    f.elements.description.value = r.description || '';
    f.elements.enabled.checked = !!r.enabled;
    f.elements.notify_feishu.checked = !!r.notify_feishu;
    $('#ruleDialog').showModal();
  }));
  body.querySelectorAll('[data-rule-toggle]').forEach((b) => (b.onclick = async () => {
    try { await api(`/api/alert-rules/${b.dataset.ruleToggle}/toggle`, {}); toast('规则状态已更新'); await loadRules(); } catch (e) { toast(e.message); }
  }));
  body.querySelectorAll('[data-rule-del]').forEach((b) => (b.onclick = async () => {
    if (!confirm('确认删除这条告警规则？')) return;
    try { await api(`/api/alert-rules/${b.dataset.ruleDel}/delete`, {}); toast('规则已删除'); await loadRules(); } catch (e) { toast(e.message); }
  }));
}

/* --- 3. Silences --- */
async function loadSilences() {
  const data = await api('/api/alert-silences');
  const rows = data.silences || [];
  const body = $('#silencesTableBody');
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="6" class="empty-row">暂无静默规则</td></tr>';
    return;
  }
  body.innerHTML = rows.map((s) => `
    <tr>
      <td><span class="badge ${s.expired ? 'expired' : 'warning'}">${s.expired ? '已过期' : '生效中'}</span></td>
      <td><strong>${esc(s.name)}</strong></td>
      <td>
        <code>env=${esc(s.env_scope)}</code> · <code>ns=${esc(s.namespace_pattern)}</code><br>
        <code>resource=${esc(s.resource_pattern)}</code> · <code>severity=${esc(s.severity)}</code>
      </td>
      <td style="white-space:nowrap;">
        <div>起：${esc(fmtTime(s.starts_at))}</div>
        <div class="muted">止：${esc(fmtTime(s.ends_at))}</div>
      </td>
      <td>${esc(s.reason || '—')}</td>
      <td>
        ${s.expired ? '<span class="muted">—</span>' : `<button class="danger sm" data-sil-expire="${esc(s.id)}">提前解除</button>`}
      </td>
    </tr>
  `).join('');

  body.querySelectorAll('[data-sil-expire]').forEach((b) => (b.onclick = async () => {
    try { await api(`/api/alert-silences/${b.dataset.silExpire}/expire`, {}); toast('已解除静默'); await refreshAll(); } catch (e) { toast(e.message); }
  }));
}

/* --- 4. Alert History & Outbox --- */
async function loadHistory() {
  const evType = $('#filterHistoryType').value;
  const qs = new URLSearchParams({ env: selectedEnv, event_type: evType, limit: '200' });
  const data = await api('/api/alert-history?' + qs.toString());
  cachedHistory = data.history || [];
  const outbox = data.outbox || [];

  const hBody = $('#historyTableBody');
  hBody.innerHTML = cachedHistory.length ? cachedHistory.map((h) => `
    <tr>
      <td style="white-space:nowrap;">${esc(fmtTime(h.ts))}</td>
      <td><span class="badge ${h.event_type === 'fired' ? 'firing' : h.event_type === 'resolved' ? 'resolved' : 'info'}">${esc(EVENT_LABELS[h.event_type] || h.event_type)}</span></td>
      <td><span class="badge ${esc(h.severity)}">${esc(SEV_LABELS[h.severity] || h.severity)}</span></td>
      <td>${esc(h.env)}</td>
      <td><code>${esc(h.resource)}</code></td>
      <td>${esc(h.message)}</td>
    </tr>
  `).join('') : '<tr><td colspan="6" class="empty-row">暂无告警历史记录</td></tr>';

  const oBody = $('#outboxTableBody');
  oBody.innerHTML = outbox.length ? outbox.map((o) => `
    <tr>
      <td style="white-space:nowrap;">${esc(fmtTime(o.created))}</td>
      <td><span class="badge ${esc(o.status)}">${esc(o.status)}</span></td>
      <td><code>${esc(o.action)}:${esc(o.event_status)}</code></td>
      <td>${esc(o.env)}</td>
      <td><code>${esc(o.target)}</code></td>
      <td>${o.attempts} 次 ${o.last_error ? `<div class="muted" style="color:#fca5a5;">${esc(o.last_error)}</div>` : ''}</td>
      <td style="max-width:360px;">${esc(o.detail)}</td>
    </tr>
  `).join('') : '<tr><td colspan="7" class="empty-row">暂无通知记录</td></tr>';
}

/* --- 5. Overview --- */
function renderOverview() {
  const envs = appState.environments || [];
  const online = envs.filter((e) => e.online).length;
  const totalPods = envs.reduce((acc, e) => acc + (e.payload?.pod_count || 0), 0);
  const totalWarnings = envs.reduce((acc, e) => acc + (e.payload?.warning_events?.length || 0), 0);
  const firing = appState.alert_summary?.firing || 0;

  $('#overviewKpis').innerHTML = `
    <div class="kpi-card ok"><div class="kpi-label">在线环境</div><div class="kpi-value">${online} / ${envs.length}</div><div class="kpi-sub">mTLS + Bearer 鉴权</div></div>
    <div class="kpi-card critical"><div class="kpi-label">活跃告警</div><div class="kpi-value">${firing}</div><div class="kpi-sub">含 Pod / 重启 / Warning</div></div>
    <div class="kpi-card info"><div class="kpi-label">纳管 Pod 总数</div><div class="kpi-value">${totalPods}</div><div class="kpi-sub">跨全部活跃集群</div></div>
    <div class="kpi-card warning"><div class="kpi-label">K8s Warning 事件</div><div class="kpi-value">${totalWarnings}</div><div class="kpi-sub">最近采集窗口</div></div>
  `;

  $('#envsTableBody').innerHTML = envs.map((e) => `
    <tr>
      <td><strong>${esc(e.name || e.id)}</strong><div class="muted"><code>${esc(e.id)}</code></div></td>
      <td><span class="dot ${e.online ? 'online' : 'offline'}"></span> ${e.online ? '在线' : '离线'} <span class="muted">(${esc(fmtAgo(e.seen))})</span></td>
      <td>Pod ${e.payload?.pod_count || 0} · PVC ${e.payload?.pvc_inventory?.length || 0} · 节点 ${e.payload?.nodes?.length || 0} · 磁盘 ${e.payload?.node_disks?.length || 0} · Warning ${e.payload?.warning_events?.length || 0}</td>
      <td>
        <label class="switch-wrap" title="点击切换该环境的自动处置开关">
          <span class="switch">
            <input type="checkbox" data-policy-toggle="${esc(e.id)}" ${e.policy?.enabled ? 'checked' : ''}>
            <span class="switch-slider"></span>
          </span>
          <span class="switch-label ${e.policy?.enabled ? 'on' : 'off'}">${e.policy?.enabled ? '自动处置已开' : '仅监测告警'}</span>
        </label>
        ${(e.config?.auto_namespaces || []).length ? `<div class="switch-hint">范围：${esc(e.config.auto_namespaces.join(', '))}</div>` : '<div class="switch-hint">仅观测（未授权自愈命名空间）</div>'}
      </td>
      <td>rev ${e.revision}</td>
      <td style="white-space:nowrap;">
        <div style="display:flex;gap:5px;">
          <button class="secondary sm" data-env-cmd="${esc(e.id)}" data-env-name="${esc(e.name || e.id)}">一键命令</button>
          <a class="btn secondary sm" href="/api/environments/${encodeURIComponent(e.id)}/install">下载清单</a>
          <button class="secondary sm" data-env-toggle="${esc(e.id)}" data-next="${e.status === 'active' ? 'disabled' : 'active'}">${e.status === 'active' ? '停用' : '启用'}</button>
        </div>
      </td>
    </tr>
  `).join('');

  $('#envsTableBody').querySelectorAll('[data-policy-toggle]').forEach((cb) => (cb.onchange = async () => {
    const id = cb.dataset.policyToggle;
    const env = (appState.environments || []).find((x) => x.id === id);
    if (!env) return;
    const nextEnabled = cb.checked;
    const wrap = cb.closest('.switch-wrap');
    if (wrap) wrap.classList.add('busy');
    try {
      await api(`/api/environments/${encodeURIComponent(id)}/policy`, {
        revision: env.revision,
        policy: { ...env.policy, enabled: nextEnabled },
      });
      toast(nextEnabled ? `环境 ${id} 已开启自动处置` : `环境 ${id} 已切换为仅监测告警`);
      await refreshAll();
    } catch (err) {
      cb.checked = !nextEnabled;
      toast('切换失败：' + err.message);
    } finally {
      if (wrap) wrap.classList.remove('busy');
    }
  }));

  $('#envsTableBody').querySelectorAll('[data-env-cmd]').forEach((b) => (b.onclick = async () => {
    const id = b.dataset.envCmd, name = b.dataset.envName;
    try {
      const res = await api(`/api/environments/${encodeURIComponent(id)}/install-token`, {});
      showEnvCreatedDialog(id, name, res.command);
    } catch (e) { toast('生成命令失败：' + e.message); }
  }));

  $('#envsTableBody').querySelectorAll('[data-env-toggle]').forEach((b) => (b.onclick = async () => {
    const id = b.dataset.envToggle, next = b.dataset.next;
    if (!confirm(`确认将环境 ${id} 设为 ${next}？`)) return;
    try { await api(`/api/environments/${id}/status`, { status: next }); toast('环境状态已更新'); await refreshAll(); } catch (e) { toast(e.message); }
  }));
}

/* --- 6. Workloads & Storage --- */
function renderWorkloads() {
  const env = activeEnvObj();
  if (!env) return;
  $('#workloadEnvHint').textContent = `当前展示环境：${env.name || env.id}`;
  const pods = (env.payload?.pods || []).filter((p) => !p.ready || p.phase !== 'Running' || (p.restarts || 0) > 0);
  $('#podsTableBody').innerHTML = pods.length ? pods.slice(0, 100).map((p) => `
    <tr>
      <td>${esc(p.namespace)}</td>
      <td><code>${esc(p.name)}</code></td>
      <td>${esc(p.resources ? p.resources.node_name || '未调度' : '—')}</td>
      <td>${p.resources ? (p.resources.pvc_claims || []).map(esc).join('、') || '无直接引用' : '—'}</td>
      <td>${esc(p.phase)}</td>
      <td><span class="badge ${p.ready ? 'ok' : 'critical'}">${p.ready ? 'Ready' : 'NotReady'}</span></td>
      <td><strong>${p.restarts || 0}</strong></td>
      <td><span class="badge ${p.opt_in ? 'info' : 'muted'}">${p.opt_in ? '已授权' : '只读'}</span></td>
    </tr>
  `).join('') : '<tr><td colspan="8" class="empty-row">当前环境所有 Pod 均健康且无重启记录</td></tr>';

  const warnings = env.payload?.warning_events || [];
  $('#warningsTableBody').innerHTML = warnings.length ? warnings.slice(0, 80).map((w) => `
    <tr>
      <td>${esc(w.namespace)}</td>
      <td><span class="badge warning">${esc(w.reason)}</span></td>
      <td><code>${esc(w.object)}</code></td>
      <td>${esc(w.message)}</td>
    </tr>
  `).join('') : '<tr><td colspan="4" class="empty-row">暂无 Warning 事件</td></tr>';

  const vols = env.payload?.volumes || [];
  $('#volumesTableBody').innerHTML = vols.length ? vols.map((v) => `
    <tr>
      <td>${esc(v.namespace)}</td>
      <td><code>${esc(v.name)}</code></td>
      <td>${esc(v.storageClass || '—')}</td>
      <td>${esc(v.requested || '—')}</td>
      <td>${['local-path','local-storage','hostpath'].includes((v.storageClass||'').toLowerCase()) ? `<span class="muted">${(v.percent || 0).toFixed(1)}% (共享节点盘)</span>` : `<span class="badge ${(v.percent || 0) >= 85 ? 'critical' : (v.percent || 0) >= 70 ? 'warning' : 'ok'}">${(v.percent || 0).toFixed(1)}%</span>`}</td>
      <td>${v.expandable ? '是' : '否'}</td>
    </tr>
  `).join('') : '<tr><td colspan="6" class="empty-row">暂无容量指标数据</td></tr>';

  const disks = env.payload?.node_disks || [];
  const diskEl = $('#nodeDisksTableBody');
  if (diskEl) {
    diskEl.innerHTML = disks.length ? disks.map((d) => {
      const usedG = ((d.used || 0) / (1024 ** 3)).toFixed(1);
      const capG = ((d.capacity || 0) / (1024 ** 3)).toFixed(1);
      const pct = Number(d.percent || 0);
      const inodeStr = d.inode_percent != null ? `${Number(d.inode_percent).toFixed(1)}%` : '—';
      const dtype = d.is_data_disk ? '数据盘' : '系统盘';
      return `
    <tr>
      <td><code>${esc(d.node)}</code></td>
      <td><code>${esc(d.mountpoint)}</code></td>
      <td>${esc(dtype)}</td>
      <td>${usedG} / ${capG} GiB</td>
      <td><span class="badge ${pct >= 85 ? 'critical' : pct >= 75 ? 'warning' : 'ok'}">${pct.toFixed(1)}%</span></td>
      <td>${esc(inodeStr)}</td>
    </tr>`;
    }).join('') : '<tr><td colspan="6" class="empty-row">暂无节点磁盘数据（需升级该集群 Agent 并开启 node-exporter）</td></tr>';
  }
}

/* --- 7. AI & Memory --- */
async function renderAI() {
  const env = activeEnvObj();
  $('#aiModelInfo').textContent = appState.model_configured ? `已配置模型：${appState.model_name}` : '未配置 LLM_API_KEY（仅返回规则证据）';
  const decs = appState.ai_decisions || [];
  $('#decisionsTableBody').innerHTML = decs.length ? decs.map((d) => `
    <tr>
      <td style="white-space:nowrap;">${esc(fmtTime(d.created))}</td>
      <td>${esc(d.env)}</td>
      <td><span class="badge ${d.status === 'approved' ? 'ok' : 'warning'}">${esc(d.status)}</span></td>
      <td>${esc(d.model || '—')} (${d.confidence != null ? (d.confidence * 100).toFixed(0) + '%' : '—'})</td>
      <td>${esc(d.reason)}</td>
    </tr>
  `).join('') : '<tr><td colspan="5" class="empty-row">暂无 AI 审批决策记录</td></tr>';

  if (env) await loadMemories(env.id, $('#memorySearch').value.trim());
}

async function loadMemories(envId, q = '') {
  const qs = new URLSearchParams({ environment: envId, q });
  const data = await api('/api/memories?' + qs.toString());
  const rows = data.memories || [];
  $('#memoriesTableBody').innerHTML = rows.length ? rows.map((m) => `
    <tr>
      <td style="white-space:nowrap;">${esc(fmtTime(m.event_at))}</td>
      <td><code>${esc(m.kind)}</code></td>
      <td>${esc(m.outcome || '—')}</td>
      <td>${esc(m.summary || m.content || '')}</td>
      <td><button class="danger sm" data-mem-del="${esc(m.id)}">删除</button></td>
    </tr>
  `).join('') : '<tr><td colspan="5" class="empty-row">暂无长期记忆</td></tr>';

  $('#memoriesTableBody').querySelectorAll('[data-mem-del]').forEach((b) => (b.onclick = async () => {
    if (!confirm('删除这条长期记忆？')) return;
    try { await api('/api/memories/delete', { environment: envId, id: b.dataset.memDel }); toast('已删除'); await loadMemories(envId, q); } catch (e) { toast(e.message); }
  }));
}

/* --- 8. Remediation & Audit --- */
function renderRemediation() {
  const env = activeEnvObj();
  if (!env) return;
  const p = env.policy || {};
  const f = $('#policyForm');
  f.elements.namespaces.value = (p.namespaces || []).join(', ');
  f.elements.pod_grace_seconds.value = p.pod_grace_seconds ?? 300;
  f.elements.cooldown_seconds.value = p.cooldown_seconds ?? 1800;
  f.elements.max_actions_per_day.value = p.max_actions_per_day ?? 2;
  f.elements.pvc_threshold_percent.value = p.pvc_threshold_percent ?? 90;
  f.elements.pvc_max_gib.value = p.pvc_max_gib ?? 200;
  f.elements.enabled.checked = !!p.enabled;
  f.elements.pod_restart.checked = !!p.pod_restart;
  f.elements.memory_resize.checked = !!p.memory_resize;
  f.elements.memory_resize.disabled = !env.config?.allow_memory_resize;
  f.elements.pvc_expand.checked = !!p.pvc_expand;
  f.elements.pvc_expand.disabled = !env.config?.allow_pvc_expand;
  f.elements.demo_cleanup.checked = !!p.demo_cleanup;

  const m = env.payload?.capabilities?.memory_gitops;
  $('#memoryGitopsInfo').textContent = m?.installed
    ? `环境 ${env.id} · Memory GitOps 已映射 ${m.routes} 个服务 (${m.credential_ready ? '凭据就绪' : '凭据未就绪'})`
    : `环境 ${env.id} · 未启用 Memory GitOps`;

  const audits = (appState.audit || []).filter((a) => selectedEnv === 'all' || a.env === selectedEnv);
  $('#auditTableBody').innerHTML = audits.length ? audits.slice(0, 120).map((a) => `
    <tr>
      <td style="white-space:nowrap;">${esc(fmtTime(a.ts))}</td>
      <td>${esc(a.env)}</td>
      <td><code>${esc(a.payload?.action)}</code></td>
      <td><code>${esc(a.payload?.target)}</code></td>
      <td><span class="badge ${a.payload?.status === 'recovered' || a.payload?.status === 'executed' ? 'ok' : 'muted'}">${esc(a.payload?.status)}</span></td>
      <td style="max-width:420px;">${esc(a.payload?.detail)}</td>
    </tr>
  `).join('') : '<tr><td colspan="6" class="empty-row">暂无审计记录</td></tr>';
}

async function refreshAll() {
  await refreshGlobalState();
  await loadCurrentView();
}

/* --- Event Wiring --- */
window.addEventListener('hashchange', () => switchView(location.hash.slice(1) || 'alerts'));

$('#globalEnvSelect').onchange = (e) => { selectedEnv = e.target.value; loadCurrentView(); };
$('#btnRefresh').onclick = () => refreshAll().then(() => toast('已刷新'));
$('#btnTestNotify').onclick = async () => {
  const env = activeEnvObj();
  try {
    const res = await api('/api/alerts/test-notify', { environment: env ? env.id : 'prod-cluster' });
    toast(res.enqueued ? '飞书测试告警已入队发送！请在飞书群或“告警历史”查看状态。' : '未配置 FEISHU_WEBHOOK_URL，仅写入测试历史。');
    await refreshAll();
  } catch (e) { toast('发送失败：' + e.message); }
};

$('#filterAlertStatus').onchange = loadAlerts;
$('#filterAlertSeverity').onchange = loadAlerts;
$('#filterAlertSearch').oninput = () => { clearTimeout(window._qTimer); window._qTimer = setTimeout(loadAlerts, 250); };

$('#btnNewRule').onclick = () => {
  const f = $('#ruleForm');
  f.reset();
  f.elements.id.value = '';
  $('#ruleDialogTitle').textContent = '新建告警规则';
  $('#ruleDialog').showModal();
};
$('#ruleForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  try {
    await api('/api/alert-rules', {
      id: f.elements.id.value.trim(),
      name: f.elements.name.value.trim(),
      metric_type: f.elements.metric_type.value,
      severity: f.elements.severity.value,
      env_scope: f.elements.env_scope.value.trim() || '*',
      namespace_pattern: f.elements.namespace_pattern.value.trim() || '*',
      threshold: Number(f.elements.threshold.value),
      duration_seconds: Number(f.elements.duration_seconds.value),
      cooldown_seconds: Number(f.elements.cooldown_seconds.value),
      description: f.elements.description.value.trim(),
      enabled: f.elements.enabled.checked,
      notify_feishu: f.elements.notify_feishu.checked,
    });
    $('#ruleDialog').close();
    toast('告警规则已保存并立即生效');
    await refreshAll();
  } catch (err) { toast('保存失败：' + err.message); }
};

$('#btnNewSilence').onclick = () => {
  const f = $('#silenceForm');
  f.reset();
  if (selectedEnv !== 'all') f.elements.env_scope.value = selectedEnv;
  $('#silenceDialog').showModal();
};
$('#silenceForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  try {
    await api('/api/alert-silences', {
      name: f.elements.name.value.trim(),
      env_scope: f.elements.env_scope.value.trim() || '*',
      namespace_pattern: f.elements.namespace_pattern.value.trim() || '*',
      resource_pattern: f.elements.resource_pattern.value.trim() || '*',
      severity: f.elements.severity.value,
      duration_minutes: Number(f.elements.duration_minutes.value),
      reason: f.elements.reason.value.trim(),
    });
    $('#silenceDialog').close();
    toast('静默规则已创建');
    await refreshAll();
  } catch (err) { toast('创建失败：' + err.message); }
};

$$('#historyTabs button').forEach((b) => (b.onclick = () => {
  $$('#historyTabs button').forEach((x) => x.classList.toggle('active', x === b));
  $('#historyEventsPanel').hidden = b.dataset.tab !== 'events';
  $('#historyOutboxPanel').hidden = b.dataset.tab !== 'outbox';
}));
$('#filterHistoryType').onchange = loadHistory;
$('#btnExportHistory').onclick = () => {
  const blob = new Blob([JSON.stringify(cachedHistory, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `obserai-alert-history-${selectedEnv}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

async function copyText(text, label = '已复制到剪贴板') {
  try {
    await navigator.clipboard.writeText(text);
    toast(label);
  } catch {
    toast('请手动复制：' + text);
  }
}

function showEnvCreatedDialog(id, name, oneLineCmd) {
  const fileName = `obserai-${id}.json`;
  $('#envCreatedDesc').textContent = `环境 ${name || id} (${id}) 已就绪，选择以下任意一种方式将 ObserAI Agent 部署到目标集群：`;
  const oneLine = oneLineCmd || `kubectl apply -f ${fileName}`;
  $('#envCreatedOneLine').textContent = oneLine;
  $('#btnCopyOneLine').onclick = () => copyText(oneLine, '一键安装命令已复制');

  const dl = $('#envCreatedDownload');
  dl.href = `/api/environments/${encodeURIComponent(id)}/install`;
  dl.textContent = `下载 ${fileName}`;
  const cmd = `kubectl apply -f ${fileName}`;
  $('#envCreatedCmd').textContent = cmd;
  $('#btnCopyDeployCmd').onclick = () => copyText(cmd, 'apply 命令已复制');
  $('#envCreatedDialog').showModal();
}

const QUICK_ENV_PRESETS = {
  monitor: { auto_namespaces: [], enabled: false },
  standard: { auto_namespaces: ['application'], enabled: true },
  full: { auto_namespaces: ['application', 'spf'], enabled: true },
};

$('#quickEnvForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  const id = f.elements.id.value.trim().toLowerCase();
  const name = f.elements.name.value.trim() || id;
  const preset = QUICK_ENV_PRESETS[f.elements.preset.value] || QUICK_ENV_PRESETS.monitor;
  const btn = f.querySelector('button[type="submit"]');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/environments', {
      id,
      name,
      enabled: preset.enabled,
      config: {
        observe_namespaces: ['application', 'spf', 'monitoring', 'infrastructure'],
        auto_namespaces: preset.auto_namespaces,
      },
    });
    f.reset();
    toast(`环境 ${id} 已快速创建`);
    await refreshAll();
    showEnvCreatedDialog(id, name, res.install_command);
  } catch (err) {
    toast('快速创建失败：' + err.message);
  } finally {
    if (btn) btn.disabled = false;
  }
};

/* --- Kite-style Kubeconfig Import --- */
let parsedKubeContexts = [];

function resetKubeImportModal() {
  parsedKubeContexts = [];
  $('#kcTextInput').value = '';
  $('#kcFileInput').value = '';
  $('#kcParseStatus').textContent = '等待输入 kubeconfig…';
  $('#kcContextsSection').hidden = true;
  $('#kcContextsList').innerHTML = '';
  $('#kcResultsSection').hidden = true;
  $('#kcResultsList').innerHTML = '';
  $('#btnRunKubeImport').disabled = true;
}

async function parseKubeconfigInput() {
  const raw = $('#kcTextInput').value.trim();
  if (!raw) {
    $('#kcParseStatus').textContent = '请先上传或粘贴 kubeconfig 内容';
    $('#kcContextsSection').hidden = true;
    $('#btnRunKubeImport').disabled = true;
    return;
  }
  $('#kcParseStatus').textContent = '正在解析 kubeconfig…';
  try {
    const res = await api('/api/environments/parse-kubeconfig', { kubeconfig: raw });
    parsedKubeContexts = res.contexts || [];
    $('#kcParseStatus').textContent = `已识别 ${parsedKubeContexts.length} 个集群 Context`;
    $('#kcContextsList').innerHTML = parsedKubeContexts.map((c, idx) => `
      <div class="kc-ctx-item" data-kc-idx="${idx}">
        <input type="checkbox" class="kc-select" ${c.is_current || parsedKubeContexts.length === 1 ? 'checked' : ''}>
        <input type="text" class="kc-id" value="${esc(c.suggested_id)}" placeholder="环境标识 (id)" pattern="[a-z0-9][a-z0-9-]*">
        <input type="text" class="kc-name" value="${esc(c.context)}" placeholder="显示名称">
        <div class="kc-ctx-meta">
          <span>Context: <code>${esc(c.context)}</code></span>
          <span>API: <code>${esc(c.server)}</code></span>
          <span class="badge info">${esc(c.auth_type)}</span>
          ${c.is_current ? '<span class="badge ok">current-context</span>' : ''}
        </div>
      </div>
    `).join('');
    $('#kcContextsSection').hidden = false;
    $('#kcResultsSection').hidden = true;
    $('#btnRunKubeImport').disabled = parsedKubeContexts.length === 0;
  } catch (err) {
    parsedKubeContexts = [];
    $('#kcParseStatus').textContent = '解析失败：' + err.message;
    $('#kcContextsSection').hidden = true;
    $('#btnRunKubeImport').disabled = true;
  }
}

$('#btnImportKubeconfig').onclick = () => {
  resetKubeImportModal();
  $('#kubeImportDialog').showModal();
};

const kcDropzone = $('#kcDropzone');
kcDropzone.onclick = () => $('#kcFileInput').click();
kcDropzone.ondragover = (e) => { e.preventDefault(); kcDropzone.classList.add('dragover'); };
kcDropzone.ondragleave = () => kcDropzone.classList.remove('dragover');
kcDropzone.ondrop = async (e) => {
  e.preventDefault();
  kcDropzone.classList.remove('dragover');
  const file = e.dataTransfer?.files?.[0];
  if (!file) return;
  $('#kcTextInput').value = await file.text();
  await parseKubeconfigInput();
};
$('#kcFileInput').onchange = async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  $('#kcTextInput').value = await file.text();
  await parseKubeconfigInput();
};
$('#kcTextInput').onpaste = () => setTimeout(parseKubeconfigInput, 50);
$('#btnParseKubeconfig').onclick = parseKubeconfigInput;

$('#btnRunKubeImport').onclick = async () => {
  const raw = $('#kcTextInput').value.trim();
  const preset = QUICK_ENV_PRESETS[$('#kcPresetSelect').value] || QUICK_ENV_PRESETS.monitor;
  const autoDeploy = $('#kcAutoDeploy').checked;
  const items = [];
  $$('#kcContextsList .kc-ctx-item').forEach((row) => {
    const idx = Number(row.dataset.kcIdx);
    const checked = row.querySelector('.kc-select').checked;
    if (!checked) return;
    const ctx = parsedKubeContexts[idx];
    items.push({
      context: ctx.context,
      id: row.querySelector('.kc-id').value.trim().toLowerCase(),
      name: row.querySelector('.kc-name').value.trim() || ctx.context,
      enabled: preset.enabled,
      config: {
        observe_namespaces: ['application', 'spf', 'monitoring', 'infrastructure'],
        auto_namespaces: preset.auto_namespaces,
      },
    });
  });
  if (!items.length) { toast('请至少勾选一个集群'); return; }
  const btn = $('#btnRunKubeImport');
  btn.disabled = true;
  btn.textContent = autoDeploy ? '正在导入并部署 Agent…' : '正在导入集群…';
  try {
    const res = await api('/api/environments/import-kubeconfig', {
      kubeconfig: raw,
      items,
      auto_deploy: autoDeploy,
    });
    const list = res.results || [];
    $('#kcResultsList').innerHTML = list.map((r, i) => {
      if (r.status === 'deployed') {
        return `<div class="kc-result-item">
          <div><span class="badge ok">已直连部署 Agent</span> <strong>${esc(r.name)}</strong> (<code>${esc(r.id)}</code>)</div>
          <div class="muted" style="margin-top:4px;">已通过 Kubeconfig 自动应用 ${r.applied_resources || 0} 个 K8s 资源，等待 Agent 心跳上报上线。</div>
        </div>`;
      }
      if (r.status === 'created_manual') {
        return `<div class="kc-result-item">
          <div><span class="badge warning">已创建 · 请手动执行一键命令</span> <strong>${esc(r.name)}</strong> (<code>${esc(r.id)}</code>)</div>
          ${r.deploy_error ? `<div class="muted" style="margin-top:4px;">直连说明：${esc(r.deploy_error)}</div>` : ''}
          <div class="deploy-cmd-box">
            <code>${esc(r.install_command)}</code>
            <button type="button" class="sm" data-kc-copy="${i}">复制命令</button>
            <a class="btn secondary sm" href="${esc(r.installer)}">下载清单</a>
          </div>
        </div>`;
      }
      return `<div class="kc-result-item">
        <div><span class="badge critical">失败</span> <strong>${esc(r.context || r.id)}</strong>：${esc(r.error)}</div>
      </div>`;
    }).join('');
    $('#kcResultsList').querySelectorAll('[data-kc-copy]').forEach((b) => {
      const idx = Number(b.dataset.kcCopy);
      b.onclick = () => copyText(list[idx].install_command, '一键安装命令已复制');
    });
    $('#kcResultsSection').hidden = false;
    toast(`导入处理完成（共 ${list.length} 个集群）`);
    await refreshAll();
  } catch (err) {
    toast('导入失败：' + err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = '一键导入选中集群';
  }
};

$('#btnNewEnv').onclick = () => { $('#envForm').reset(); $('#envDialog').showModal(); };
$('#envForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  const splitNs = (v) => v.split(',').map((s) => s.trim()).filter(Boolean);
  const id = f.elements.id.value.trim();
  const name = f.elements.name.value.trim();
  try {
    const res = await api('/api/environments', {
      id,
      name,
      enabled: f.elements.enabled.checked,
      config: {
        observe_namespaces: splitNs(f.elements.observe.value),
        auto_namespaces: splitNs(f.elements.auto.value),
        allow_pvc_expand: f.elements.allow_pvc_expand.checked,
        agent_image: f.elements.image.value.trim(),
        prometheus_url: f.elements.prometheus.value.trim(),
      },
    });
    $('#envDialog').close();
    toast('新环境已创建');
    await refreshAll();
    showEnvCreatedDialog(id, name, res.install_command);
  } catch (err) { toast('创建失败：' + err.message); }
};

$('#aiAskForm').onsubmit = async (e) => {
  e.preventDefault();
  const env = activeEnvObj();
  if (!env) return;
  const q = $('#aiQuestion').value.trim();
  if (!q) return;
  $('#aiAnswer').textContent = '正在结合实时告警、监测证据与长期记忆分析中…';
  try {
    const res = await api('/api/ask', { environment: env.id, question: q });
    $('#aiAnswer').textContent = res.answer || '无返回内容';
    await loadMemories(env.id, $('#memorySearch').value.trim());
  } catch (err) { $('#aiAnswer').textContent = '请求失败：' + err.message; }
};
$('#btnSearchMemory').onclick = () => {
  const env = activeEnvObj();
  if (env) loadMemories(env.id, $('#memorySearch').value.trim());
};

$('#policyForm').onsubmit = async (e) => {
  e.preventDefault();
  const env = activeEnvObj();
  if (!env) return;
  const f = e.target;
  const namespaces = f.elements.namespaces.value.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    await api(`/api/environments/${env.id}/policy`, {
      revision: env.revision,
      policy: {
        ...env.policy,
        namespaces,
        enabled: f.elements.enabled.checked,
        pod_restart: f.elements.pod_restart.checked,
        memory_resize: f.elements.memory_resize.checked,
        pvc_expand: f.elements.pvc_expand.checked,
        demo_cleanup: f.elements.demo_cleanup.checked,
        pod_grace_seconds: Number(f.elements.pod_grace_seconds.value),
        cooldown_seconds: Number(f.elements.cooldown_seconds.value),
        max_actions_per_day: Number(f.elements.max_actions_per_day.value),
        pvc_threshold_percent: Number(f.elements.pvc_threshold_percent.value),
        pvc_max_gib: Number(f.elements.pvc_max_gib.value),
      },
    });
    toast('自愈策略已更新');
    await refreshAll();
  } catch (err) { toast('保存失败：' + err.message); }
};
$('#btnExportAudit').onclick = () => {
  const blob = new Blob([JSON.stringify(appState.audit || [], null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `obserai-audit-${selectedEnv}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

/* --- Init --- */
refreshGlobalState().then(() => {
  switchView(location.hash.slice(1) || 'alerts');
  setInterval(() => refreshAll().catch(() => {}), 15000);
}).catch((err) => toast('初始化失败：' + err.message));
