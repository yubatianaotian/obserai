"""HolmesGPT-inspired pluggable read-only Toolset Registry & Markdown Runbook Catalog."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time

try:
    import yaml
except ImportError:
    yaml = None

import long_term_memory as memory

HUB_DIR = Path(__file__).resolve().parent
DEFAULT_TOOLSETS_YAML = HUB_DIR / 'toolsets.yaml'
DEFAULT_RUNBOOKS_DIR = HUB_DIR / 'runbooks'

DEFAULT_TOOLSET_CONFIG = {
    'k8s_snapshot': {'enabled': True, 'output_budget_chars': 2800},
    'change_tracker': {'enabled': True, 'output_budget_chars': 1800},
    'log_analyzer': {'enabled': True, 'output_budget_chars': 3200},
    'runbook_catalog': {'enabled': True, 'output_budget_chars': 2400},
    'incident_memory': {'enabled': True, 'output_budget_chars': 2400},
}


def _truncate_json(obj, budget_chars):
    raw = json.dumps(obj, ensure_ascii=False)
    if len(raw) <= budget_chars:
        return obj, False, len(raw)
    # Trim string values cleanly while preserving valid structure
    if isinstance(obj, dict):
        trimmed = {}
        used = 2
        for k, v in obj.items():
            vr = json.dumps(v, ensure_ascii=False)
            if used + len(k) + len(vr) + 6 <= budget_chars:
                trimmed[k] = v
                used += len(k) + len(vr) + 6
            elif isinstance(v, str) and budget_chars - used > 80:
                trimmed[k] = v[:max(40, budget_chars - used - 24)] + '...(truncated)'
                used = budget_chars
                break
            elif isinstance(v, list) and v and budget_chars - used > 120:
                trimmed[k] = v[:2]
                used = budget_chars
                break
        trimmed['_truncated'] = True
        final_len = len(json.dumps(trimmed, ensure_ascii=False))
        return trimmed, True, final_len
    if isinstance(obj, list):
        kept = []
        used = 2
        for item in obj:
            ir = json.dumps(item, ensure_ascii=False)
            if used + len(ir) + 2 > budget_chars:
                break
            kept.append(item)
            used += len(ir) + 2
        return kept, True, used
    return str(obj)[:budget_chars], True, budget_chars


class RunbookCatalog:
    """Loads institutional SRE Markdown runbooks from runbooks/catalog.json."""

    def __init__(self, runbooks_dir=DEFAULT_RUNBOOKS_DIR):
        self.dir = Path(runbooks_dir)
        self.entries = []
        cat_path = self.dir / 'catalog.json'
        if cat_path.exists():
            try:
                data = json.loads(cat_path.read_text(encoding='utf-8'))
                self.entries = [e for e in (data.get('runbooks') or []) if isinstance(e, dict)]
            except (OSError, ValueError):
                self.entries = []

    def match(self, triage_category, evidence, max_results=2):
        reason = str(evidence.get('reason') or '')
        term_reason = str(evidence.get('term_reason') or '')
        log_text = str(evidence.get('log_excerpt') or '').lower()
        ev_text = ' '.join(
            f"{e.get('reason', '')} {e.get('message', '')}"
            for e in (evidence.get('warning_events') or [])
            if isinstance(e, dict)
        ).lower()
        blob = f"{reason} {term_reason} {log_text} {ev_text}".lower()
        if evidence.get('recent_change'):
            blob += ' recent_change release deployment'
        if evidence.get('error_spike'):
            blob += ' error_spike log-spike'
        if evidence.get('resource_context'):
            rc = evidence['resource_context']
            if (rc.get('node') or {}).get('disk_pressure'):
                blob += ' disk_pressure'
            for d in (rc.get('node_disks') or []):
                if isinstance(d, dict) and (d.get('inode_percent') or 0) >= 85:
                    blob += ' inode'

        scored = []
        for entry in self.entries:
            score = 0
            if triage_category and triage_category in (entry.get('triage_categories') or []):
                score += 6
            for mr in (entry.get('match_reasons') or []):
                if mr.lower() in reason.lower() or mr.lower() in term_reason.lower() or mr.lower() in ev_text:
                    score += 4
            for kw in (entry.get('keywords') or []):
                if kw.lower() in blob:
                    score += 1
            if score >= 4:
                scored.append((score, entry))

        scored.sort(key=lambda x: x[0], reverse=True)
        results = []
        for score, entry in scored[:max_results]:
            md_path = self.dir / str(entry.get('file') or '')
            content = ''
            if md_path.exists():
                try:
                    content = md_path.read_text(encoding='utf-8').strip()
                except OSError:
                    content = ''
            results.append({
                'id': entry.get('id', ''),
                'title': entry.get('title', ''),
                'score': score,
                'content': content[:1400],
            })
        return results


class ToolsetRegistry:
    """YAML-configured, environment-scoped, read-only toolset executor with output budgeting."""

    def __init__(self, config_path=DEFAULT_TOOLSETS_YAML, runbooks_dir=DEFAULT_RUNBOOKS_DIR, overrides=None):
        self.config = {k: dict(v) for k, v in DEFAULT_TOOLSET_CONFIG.items()}
        p = Path(config_path) if config_path else None
        if p and p.exists() and yaml is not None:
            try:
                loaded = yaml.safe_load(p.read_text(encoding='utf-8')) or {}
                for name, cfg in (loaded.get('toolsets') or {}).items():
                    if isinstance(cfg, dict):
                        base = dict(self.config.get(name, {}))
                        base.update(cfg)
                        self.config[name] = base
            except Exception:
                pass
        if isinstance(overrides, dict):
            for name, cfg in overrides.items():
                if isinstance(cfg, dict):
                    base = dict(self.config.get(name, {}))
                    base.update(cfg)
                    self.config[name] = base
        self.runbooks = RunbookCatalog(runbooks_dir)

    def is_enabled(self, name):
        return bool((self.config.get(name) or {}).get('enabled', False))

    def enabled_toolsets(self):
        return [k for k, v in self.config.items() if v.get('enabled', False)]

    def budget_for(self, name):
        return int((self.config.get(name) or {}).get('output_budget_chars', 2400))

    def execute(self, toolset_name, evidence, *, triage_category='', db_path=None, env=None):
        """Execute a read-only toolset and return (data, trace_dict)."""
        t0 = time.perf_counter()
        if not self.is_enabled(toolset_name):
            return None, {
                'toolset': toolset_name,
                'status': 'disabled',
                'duration_ms': 0.0,
                'matched': 0,
                'truncated': False,
                'chars': 0,
            }

        raw = None
        matched = 0
        status = 'ok'
        try:
            if toolset_name == 'k8s_snapshot':
                raw = {
                    'pod': {
                        'environment': evidence.get('environment', env or ''),
                        'namespace': evidence.get('namespace', ''),
                        'pod_name': evidence.get('pod_name', ''),
                        'workload': evidence.get('workload', ''),
                        'phase': evidence.get('phase'),
                        'ready': evidence.get('ready'),
                        'reason': evidence.get('reason', ''),
                        'restarts': evidence.get('restarts', 0),
                        'container': evidence.get('container', ''),
                        'exit_code': evidence.get('exit_code'),
                        'term_reason': evidence.get('term_reason', ''),
                        'term_message': evidence.get('term_message', ''),
                    },
                    'warning_events': (evidence.get('warning_events') or [])[:8],
                }
                if evidence.get('resource_context') is not None:
                    raw['resource_context'] = evidence['resource_context']
                matched = 1 + len(raw['warning_events']) + (1 if 'resource_context' in raw else 0)

            elif toolset_name == 'change_tracker':
                rc = evidence.get('recent_change')
                if isinstance(rc, dict) and rc:
                    raw = rc
                    matched = 1
                else:
                    raw = None
                    matched = 0

            elif toolset_name == 'log_analyzer':
                excerpt = str(evidence.get('log_excerpt') or '').strip()
                spike = evidence.get('error_spike') if isinstance(evidence.get('error_spike'), dict) else None
                raw = {}
                if excerpt:
                    raw['log_source'] = evidence.get('log_source', '')
                    raw['log_excerpt'] = excerpt
                    matched += 1
                if spike:
                    raw['error_spike'] = spike
                    matched += 1
                if not raw:
                    raw = None

            elif toolset_name == 'runbook_catalog':
                rbs = self.runbooks.match(triage_category, evidence, max_results=2)
                raw = rbs if rbs else None
                matched = len(rbs)

            elif toolset_name == 'incident_memory':
                hist = self._recall_memory(db_path, env, evidence)
                raw = hist if hist else None
                matched = len(hist)

            else:
                status = 'unknown_toolset'
        except Exception as exc:
            status = f'error:{type(exc).__name__}'
            raw = None

        truncated = False
        chars = 0
        if raw is not None:
            raw, truncated, chars = _truncate_json(raw, self.budget_for(toolset_name))

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return raw, {
            'toolset': toolset_name,
            'status': status,
            'duration_ms': elapsed_ms,
            'matched': matched,
            'truncated': truncated,
            'chars': chars,
        }

    @staticmethod
    def _recall_memory(db_path, env, evidence):
        if not db_path or not env:
            return []
        query = ' '.join(
            str(evidence.get(k) or '')
            for k in ('namespace', 'workload', 'reason', 'term_reason')
        ).strip()
        if not query:
            return []
        try:
            with closing(sqlite3.connect(db_path, timeout=5)) as c:
                c.row_factory = sqlite3.Row
                c.execute('PRAGMA query_only=ON')
                return memory.context(memory.recall(c, env, query, incidents_only=True), budget=4500)
        except Exception:
            return []
