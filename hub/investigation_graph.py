"""Explicit LangGraph StateGraph multi-step SRE fault investigation workflow.

Architecture (inspired by HolmesGPT + LangGraph best practices):
    START -> triage -> gather_evidence -> synthesize -> verify_guardrails
                                              ^                 |
                                              +--- (refine) ----+  (max 1 retry)
                                                                |
                                                                v
                                                               END
"""
import json
from typing import Any, TypedDict

try:
    from langgraph.graph import END, START, StateGraph
    HAS_LANGGRAPH = True
except ImportError:
    END = '__end__'
    START = '__start__'
    StateGraph = None
    HAS_LANGGRAPH = False

from toolsets import ToolsetRegistry


class InvestigationState(TypedDict, total=False):
    env: str
    db_path: str | None
    raw_evidence: dict[str, Any]
    triage_category: str
    planned_toolsets: list[str]
    gathered: dict[str, Any]
    matched_runbooks: list[dict[str, Any]]
    tool_traces: list[dict[str, Any]]
    root_cause: str
    suggestion: str
    restart_helpful: bool
    guardrail_issues: list[str]
    iterations: int
    max_iterations: int


def classify_incident(evidence: dict[str, Any]) -> tuple[str, list[str]]:
    """Deterministic SRE triage that routes each incident to the highest-signal toolsets."""
    reason = str(evidence.get('reason') or '')
    term_reason = str(evidence.get('term_reason') or '')
    exit_code = evidence.get('exit_code')
    recent_change = evidence.get('recent_change') if isinstance(evidence.get('recent_change'), dict) else None
    error_spike = evidence.get('error_spike') if isinstance(evidence.get('error_spike'), dict) else None
    rc = evidence.get('resource_context') if isinstance(evidence.get('resource_context'), dict) else None
    events = evidence.get('warning_events') or []

    has_mount_event = any(
        isinstance(e, dict) and e.get('reason') in ('FailedMount', 'FailedAttachVolume')
        for e in events
    )
    has_fresh_disk_pressure = False
    if rc:
        if (rc.get('node') or {}).get('disk_pressure'):
            has_fresh_disk_pressure = True
        for d in (rc.get('node_disks') or []):
            if isinstance(d, dict) and d.get('fresh') is True:
                if (d.get('percent') or 0) >= 85 or (d.get('inode_percent') or 0) >= 90:
                    has_fresh_disk_pressure = True

    is_recent_deploy = bool(
        recent_change
        and isinstance(recent_change.get('minutes_ago'), (int, float))
        and 0 <= recent_change['minutes_ago'] <= 120
    )

    if error_spike or 'PostDeployLogErrorSpike' in reason or 'LogErrorSpike' in reason:
        return 'silent_log_regression', ['log_analyzer', 'change_tracker', 'runbook_catalog', 'k8s_snapshot', 'incident_memory']

    if has_mount_event or (reason == 'ContainerCreating' and has_fresh_disk_pressure):
        return 'storage_mount_pressure', ['k8s_snapshot', 'runbook_catalog', 'incident_memory', 'change_tracker']

    if 'ImagePull' in reason or 'ErrImagePull' in reason:
        return 'image_pull_failure', ['k8s_snapshot', 'change_tracker', 'runbook_catalog', 'incident_memory']

    if 'OOMKilled' in reason or term_reason == 'OOMKilled' or exit_code == 137:
        return 'oom_memory', ['k8s_snapshot', 'log_analyzer', 'change_tracker', 'runbook_catalog', 'incident_memory']

    if is_recent_deploy:
        return 'post_deploy_crash', ['change_tracker', 'log_analyzer', 'k8s_snapshot', 'runbook_catalog', 'incident_memory']

    return 'general_pod_failure', ['k8s_snapshot', 'log_analyzer', 'change_tracker', 'runbook_catalog', 'incident_memory']


def evaluate_guardrails(state: InvestigationState) -> list[str]:
    """Check LLM output against production SRE anti-hallucination & actionability guardrails."""
    issues = []
    root_cause = str(state.get('root_cause') or '')
    suggestion = str(state.get('suggestion') or '')
    triage = str(state.get('triage_category') or '')
    gathered = state.get('gathered') or {}

    rc_change = gathered.get('change_tracker') if isinstance(gathered.get('change_tracker'), dict) else None
    k8s = gathered.get('k8s_snapshot') if isinstance(gathered.get('k8s_snapshot'), dict) else {}
    res_ctx = k8s.get('resource_context') if isinstance(k8s.get('resource_context'), dict) else None

    # Guardrail 1: Release-attributed failures must include the exact actionable rollback command.
    if triage in ('post_deploy_crash', 'silent_log_regression') and rc_change:
        rollback_cmd = str(rc_change.get('rollback_cmd') or '').strip()
        mentions_release = any(k in root_cause for k in ('发版', '发布', '镜像', '版本', '部署', 'ArgoCD', '回归'))
        has_rollback = ('rollout undo' in suggestion) or (rollback_cmd and rollback_cmd in suggestion)
        if rollback_cmd and mentions_release and not has_rollback:
            issues.append(f'已判定为发版引发故障，suggestion 必须包含可直接执行的回滚命令：{rollback_cmd}')

    # Guardrail 2: Stale disk metrics (fresh != true) must never be stated as confirmed disk-full root cause.
    if res_ctx:
        disks = [d for d in (res_ctx.get('node_disks') or []) if isinstance(d, dict)]
        if disks and all(d.get('fresh') is not True for d in disks):
            claims_disk_full = any(k in root_cause for k in ('磁盘满', '磁盘已满', 'Inode耗尽', 'inode耗尽', '空间不足'))
            notes_stale = any(k in root_cause + suggestion for k in ('过期', 'fresh', '不确定', '核实', '待确认', '可能'))
            if claims_disk_full and not notes_stale:
                issues.append('所有节点磁盘指标均为 fresh=false（已过期），不得直接断言磁盘/Inode 已满，需明确说明指标过期与不确定性。')

    # Guardrail 3: Never recommend simple Pod restart for OOM / silent code regression / image pull errors.
    if triage in ('oom_memory', 'silent_log_regression', 'image_pull_failure') and state.get('restart_helpful') is True:
        issues.append(f'故障类别 {triage} 无法通过单纯重启 Pod 根治，restart_helpful 应为 false。')

    return issues


def build_investigation_payload(state: InvestigationState) -> dict[str, Any]:
    """Assemble compact, high-signal evidence packet from gathered toolset outputs."""
    gathered = state.get('gathered') or {}
    packet = {
        'triage_category': state.get('triage_category', 'general_pod_failure'),
        'evidence_by_toolset': gathered,
    }
    if state.get('guardrail_issues'):
        packet['previous_attempt_feedback'] = {
            'previous_root_cause': state.get('root_cause', ''),
            'previous_suggestion': state.get('suggestion', ''),
            'guardrail_issues_to_fix': state['guardrail_issues'],
        }
    return packet


def run_investigation(
    evidence: dict[str, Any],
    *,
    synthesizer,
    db_path: str | None = None,
    env: str | None = None,
    registry: ToolsetRegistry | None = None,
    max_iterations: int = 2,
) -> dict[str, Any]:
    """Execute the multi-step LangGraph StateGraph SRE investigation and return result + trace."""
    reg = registry or ToolsetRegistry()

    def triage_node(state: InvestigationState) -> dict[str, Any]:
        category, planned = classify_incident(state['raw_evidence'])
        return {
            'triage_category': category,
            'planned_toolsets': planned,
            'iterations': 0,
            'max_iterations': max(1, max_iterations),
            'guardrail_issues': [],
        }

    def gather_evidence_node(state: InvestigationState) -> dict[str, Any]:
        gathered = {}
        traces = []
        matched_runbooks = []
        for ts_name in state.get('planned_toolsets') or []:
            data, trace = reg.execute(
                ts_name,
                state['raw_evidence'],
                triage_category=state.get('triage_category', ''),
                db_path=state.get('db_path'),
                env=state.get('env'),
            )
            traces.append(trace)
            if data is not None:
                gathered[ts_name] = data
                if ts_name == 'runbook_catalog' and isinstance(data, list):
                    matched_runbooks = [
                        {'id': r.get('id', ''), 'title': r.get('title', '')}
                        for r in data
                        if isinstance(r, dict)
                    ]
        return {
            'gathered': gathered,
            'tool_traces': traces,
            'matched_runbooks': matched_runbooks,
        }

    def synthesize_node(state: InvestigationState) -> dict[str, Any]:
        packet = build_investigation_payload(state)
        root_cause, suggestion, restart_helpful = synthesizer(packet, state)
        return {
            'root_cause': root_cause,
            'suggestion': suggestion,
            'restart_helpful': bool(restart_helpful),
            'iterations': int(state.get('iterations', 0)) + 1,
        }

    def verify_guardrails_node(state: InvestigationState) -> dict[str, Any]:
        issues = evaluate_guardrails(state)
        updates: dict[str, Any] = {'guardrail_issues': issues}
        # On final iteration, auto-repair deterministic rollback command omission as safety net.
        if issues and int(state.get('iterations', 0)) >= int(state.get('max_iterations', 2)):
            rc_change = (state.get('gathered') or {}).get('change_tracker')
            if isinstance(rc_change, dict) and rc_change.get('rollback_cmd'):
                cmd = str(rc_change['rollback_cmd'])
                sug = str(state.get('suggestion') or '')
                if 'rollout undo' not in sug and cmd not in sug:
                    updates['suggestion'] = (f'优先回滚：{cmd}。' + sug)[:400]
            if state.get('triage_category') in ('oom_memory', 'silent_log_regression', 'image_pull_failure'):
                updates['restart_helpful'] = False
        return updates

    def route_after_verify(state: InvestigationState) -> str:
        if state.get('guardrail_issues') and int(state.get('iterations', 0)) < int(state.get('max_iterations', 2)):
            return 'refine'
        return 'done'

    init_state: InvestigationState = {
        'env': env or str(evidence.get('environment') or ''),
        'db_path': db_path,
        'raw_evidence': evidence,
    }

    if HAS_LANGGRAPH and StateGraph is not None:
        graph = StateGraph(InvestigationState)
        graph.add_node('triage', triage_node)
        graph.add_node('gather_evidence', gather_evidence_node)
        graph.add_node('synthesize', synthesize_node)
        graph.add_node('verify_guardrails', verify_guardrails_node)

        graph.add_edge(START, 'triage')
        graph.add_edge('triage', 'gather_evidence')
        graph.add_edge('gather_evidence', 'synthesize')
        graph.add_edge('synthesize', 'verify_guardrails')
        graph.add_conditional_edges(
            'verify_guardrails',
            route_after_verify,
            {'refine': 'synthesize', 'done': END},
        )
        final_state = graph.compile().invoke(init_state)
        engine = 'langgraph-stategraph'
    else:
        # Pure-Python deterministic fallback executing the exact same state machine
        state: InvestigationState = dict(init_state)
        state.update(triage_node(state))
        state.update(gather_evidence_node(state))
        while True:
            state.update(synthesize_node(state))
            state.update(verify_guardrails_node(state))
            if route_after_verify(state) == 'done':
                break
        final_state = state
        engine = 'python-state-machine'

    return {
        'root_cause': final_state.get('root_cause', ''),
        'suggestion': final_state.get('suggestion', ''),
        'restart_helpful': bool(final_state.get('restart_helpful', False)),
        'trace': {
            'engine': engine,
            'triage_category': final_state.get('triage_category', ''),
            'iterations': int(final_state.get('iterations', 1)),
            'matched_runbooks': final_state.get('matched_runbooks', []),
            'tool_traces': final_state.get('tool_traces', []),
            'guardrail_issues_remaining': final_state.get('guardrail_issues', []),
        },
    }
