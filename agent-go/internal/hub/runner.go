package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"obserai-agent-go/internal/collector"
	"obserai-agent-go/internal/protocol"
	"obserai-agent-go/internal/redact"
)

type AgentState struct {
	Revision  int                   `json:"revision"`
	LastCycle float64               `json:"last_cycle"`
	Audit     []protocol.AuditEvent `json:"audit"`
}

type Runner struct {
	collector *collector.K8sCollector
	hubClient *Client
	ceiling   protocol.LocalCeiling
	statePath string
	interval  time.Duration
	state     AgentState
	policy    *protocol.Policy
}

func NewRunner(col *collector.K8sCollector, hc *Client, ceiling protocol.LocalCeiling, statePath string, interval time.Duration) *Runner {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	r := &Runner{
		collector: col,
		hubClient: hc,
		ceiling:   ceiling,
		statePath: statePath,
		interval:  interval,
		state:     AgentState{Audit: []protocol.AuditEvent{}},
	}
	if raw, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(raw, &r.state)
	}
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

// Run executes the report loop until ctx is canceled.
// Unlike the legacy Python agent that POSTed twice per 10s cycle, this Go agent
// sends a single compact report per cycle unless a remediation action occurs.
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
	report, _ := r.collector.Collect(ctx, 0, r.state.Revision)
	sentCount := len(r.state.Audit)
	if sentCount > 200 {
		sentCount = 200
	}
	report.Audit = r.state.Audit[:sentCount]

	msg, err := r.hubClient.Report(ctx, report)
	if err != nil {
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
	r.state.Revision = msg.Revision
	r.state.LastCycle = float64(time.Now().UnixNano()) / 1e9
	if sentCount > 0 {
		r.state.Audit = r.state.Audit[sentCount:]
	}
	_ = r.saveState()

	summary, _ := json.Marshal(map[string]any{
		"runtime":    "go-informer",
		"version":    protocol.Version,
		"env":        report.Environment,
		"pods":       report.PodCount,
		"nodes":      len(report.Nodes),
		"node_disks": len(report.NodeDisks),
		"pvcs":       len(report.Volumes),
		"incidents":  len(report.Incidents),
		"errors":     report.Errors,
	})
	fmt.Println(string(summary))
}

// Healthcheck returns nil if last_cycle in state.json is fresher than 300s.
func Healthcheck(statePath string) error {
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	var st AgentState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	age := float64(time.Now().Unix()) - st.LastCycle
	if age >= 300 {
		return fmt.Errorf("agent heartbeat stale: %.0fs", age)
	}
	return nil
}
