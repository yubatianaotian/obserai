package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"k8s.io/client-go/kubernetes"

	"obserai-agent-go/internal/collector"
	"obserai-agent-go/internal/protocol"
	"obserai-agent-go/internal/redact"
	"obserai-agent-go/internal/remediate"
)

type Runner struct {
	collector   *collector.K8sCollector
	hubClient   *Client
	ceiling     protocol.LocalCeiling
	statePath   string
	interval    time.Duration
	state       remediate.State
	engine      *remediate.Engine
	policy      *protocol.Policy
	policyUntil float64
	aiRequired  bool
	aiDecisions map[string]protocol.AIDecision
	acks        []protocol.CommandAck
}

func NewRunner(
	client kubernetes.Interface,
	envID string,
	col *collector.K8sCollector,
	hc *Client,
	ceiling protocol.LocalCeiling,
	statePath string,
	interval time.Duration,
) *Runner {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	r := &Runner{
		collector:   col,
		hubClient:   hc,
		ceiling:     ceiling,
		statePath:   statePath,
		interval:    interval,
		state:       remediate.NewState(),
		aiDecisions: make(map[string]protocol.AIDecision),
		acks:        []protocol.CommandAck{},
	}
	if raw, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(raw, &r.state)
	}
	r.state.EnsureMaps()
	r.engine = remediate.NewEngine(client, envID, ceiling, &r.state, r.saveState)
	return r
}

func (r *Runner) saveState() error {
	if err := os.MkdirAll(filepath.Dir(r.statePath), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(r.state)
	if err != nil {
		return err
	}
	tmp := r.statePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.statePath)
}

// Run executes the report + bounded remediation loop until ctx is canceled.
// Normal cycles perform a single compact POST; a follow-up POST is only sent when
// a remediation action actually runs so audit events arrive immediately.
func (r *Runner) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	r.runOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runOnce(ctx)
		}
	}
}

func (r *Runner) runOnce(ctx context.Context) {
	now := float64(time.Now().UnixNano()) / 1e9
	report, snap := r.collector.Collect(ctx, r.engine.PendingCount(), r.state.Revision)
	r.engine.VerifyActions(now, report, snap)
	report.Proposals = r.engine.BuildProposals(now, r.policy, r.policyUntil, r.state.Revision, report, snap)

	sentCount := len(r.state.Audit)
	if sentCount > 200 {
		sentCount = 200
	}
	report.Audit = r.state.Audit[:sentCount]
	report.Acks = r.acks

	msg, err := r.hubClient.Report(ctx, report)
	if err != nil {
		r.policyUntil = 0
		out, _ := json.Marshal(map[string]any{
			"runtime":     "go-informer",
			"error":       redact.Text(err.Error()),
			"new_actions": "paused",
		})
		fmt.Println(string(out))
		return
	}

	if msg.Revision < r.state.Revision {
		fmt.Println(`{"runtime":"go-informer","error":"策略版本回退被拒绝"}`)
		return
	}
	eff := protocol.EffectivePolicy(msg.Policy, r.ceiling)
	r.policy = &eff
	r.policyUntil = msg.ExpiresAt
	r.state.Revision = msg.Revision
	r.aiRequired = msg.AIExecutionRequired
	r.aiDecisions = msg.Decisions
	if r.aiDecisions == nil {
		r.aiDecisions = make(map[string]protocol.AIDecision)
	}
	if sentCount > 0 {
		r.state.Audit = r.state.Audit[sentCount:]
	}
	r.acks = []protocol.CommandAck{}

	// Reject any unsupported demo commands cleanly with acks.
	for _, cmd := range msg.Commands {
		if _, done := r.state.Done[cmd.ID]; done {
			r.acks = append(r.acks, protocol.CommandAck{ID: cmd.ID, Status: "already-processed"})
			continue
		}
		r.acks = append(r.acks, protocol.CommandAck{ID: cmd.ID, Status: "rejected"})
	}

	nowAfter := float64(time.Now().UnixNano()) / 1e9
	acted := r.engine.Remediate(ctx, nowAfter, r.policy, r.policyUntil, r.state.Revision, r.aiRequired, r.aiDecisions, report, snap)
	r.engine.PruneState(nowAfter, report)
	r.state.LastCycle = nowAfter
	_ = r.saveState()

	// Only perform a second POST if a remediation action or command ACK just occurred.
	if acted || len(r.acks) > 0 {
		auditCount := len(r.state.Audit)
		if auditCount > 200 {
			auditCount = 200
		}
		report.Audit = r.state.Audit[:auditCount]
		report.Acks = r.acks
		report.ControllerStatus.Pending = r.engine.PendingCount()
		_, _ = r.hubClient.Report(ctx, report)
	}

	summary, _ := json.Marshal(map[string]any{
		"runtime":         "go-informer",
		"version":         protocol.Version,
		"env":             report.Environment,
		"pods":            report.PodCount,
		"nodes":           len(report.Nodes),
		"node_disks":      len(report.NodeDisks),
		"pvcs":            len(report.Volumes),
		"incidents":       len(report.Incidents),
		"pending_actions": r.engine.PendingCount(),
		"errors":          report.Errors,
	})
	fmt.Println(string(summary))
}

// Healthcheck returns nil if last_cycle in state.json is fresher than 300s.
func Healthcheck(statePath string) error {
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var st remediate.State
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	age := float64(time.Now().Unix()) - st.LastCycle
	if age >= 300 {
		return fmt.Errorf("agent heartbeat stale: %.0fs", age)
	}
	return nil
}
