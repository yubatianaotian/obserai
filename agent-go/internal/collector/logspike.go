package collector

import (
	"context"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"obserai-agent-go/internal/protocol"
	"obserai-agent-go/internal/redact"
)

const (
	// Only scan healthy Running pods whose Deployment rolled out recently (within 30 min).
	postDeployScanMaxAgeMin = 30
	// Minimum error lines in a 60s window to qualify as a post-deploy log error spike.
	logSpikeMinErrors = 5
	// Spike ratio threshold when a previous non-zero baseline exists.
	logSpikeMinRatio = 3.0
	// Rolling scan window in seconds.
	logSpikeWindowSec = 60
)

var (
	// High-confidence application error indicators across Java/Go/Python/Node/Nginx.
	errorLinePattern = regexp.MustCompile(`(?i)(\b(ERROR|FATAL|PANIC|CRITICAL|SEVERE|Exception|Traceback|NullPointerException|OutOfMemoryError|RuntimeException|Segmentation fault|deadlock|connection refused|dial tcp .* i/o timeout|context deadline exceeded)\b|HTTP/1\.[01]"\s+5\d\d\b|\bstatus[=:\s]+5\d\d\b|"level"\s*:\s*"(error|fatal|panic)")`)
	// False-positive guard (e.g. "errors: 0", "err=nil", "no error", "error_count=0").
	falsePositivePattern = regexp.MustCompile(`(?i)(\berrors?\s*[:=]\s*0\b|\b0\s+errors?\b|\berr(or)?\s*[:=]\s*(nil|null|none)\b|\bno\s+errors?\b|"err_msg"\s*:\s*"No Error")`)
	// Normalize timestamps, UUIDs, hex IDs, and numbers to deduplicate error signatures.
	sigNormPattern = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|0x[0-9a-fA-F]+|\b\d{4,}\b)`)
)

type logSpikeState struct {
	lastScanAt    time.Time
	baselineCount int
	lastRevision  string
	cachedSpike   *protocol.LogErrorSpike
	cachedExcerpt string
}

// AnalyzeLogErrors counts error lines in a log window, filters false positives,
// and returns (errorCount, topDeduplicatedSignatures, redactedExcerpt).
func AnalyzeLogErrors(raw string) (int, []string, string) {
	lines := strings.Split(raw, "\n")
	errCount := 0
	sigCounts := make(map[string]int)
	var samples []string

	for _, ln := range lines {
		s := strings.TrimSpace(ln)
		if s == "" {
			continue
		}
		if !errorLinePattern.MatchString(s) || falsePositivePattern.MatchString(s) {
			continue
		}
		errCount++
		redacted := redact.Text(s)
		if len(samples) < 12 {
			samples = append(samples, redacted)
		}
		sig := strings.TrimSpace(sigNormPattern.ReplaceAllString(redacted, "<*>"))
		if len(sig) > 140 {
			sig = sig[:140]
		}
		sigCounts[sig]++
	}

	type sigKV struct {
		sig string
		cnt int
	}
	var kvs []sigKV
	for k, v := range sigCounts {
		kvs = append(kvs, sigKV{sig: k, cnt: v})
	}
	sort.Slice(kvs, func(i, j int) bool {
		if kvs[i].cnt != kvs[j].cnt {
			return kvs[i].cnt > kvs[j].cnt
		}
		return kvs[i].sig < kvs[j].sig
	})

	top := make([]string, 0, 3)
	for i := 0; i < len(kvs) && i < 3; i++ {
		top = append(top, fmt.Sprintf("[x%d] %s", kvs[i].cnt, kvs[i].sig))
	}
	return errCount, top, redact.Log(strings.Join(samples, "\n"), 3000)
}

// EvaluateLogSpike decides whether errorCount represents a meaningful spike over baseline.
func EvaluateLogSpike(errorCount, baseline int, topSigs []string) *protocol.LogErrorSpike {
	if errorCount < logSpikeMinErrors {
		return nil
	}
	var ratio float64
	if baseline <= 0 {
		ratio = float64(errorCount)
	} else {
		ratio = math.Round(float64(errorCount)/float64(baseline)*10) / 10
		if ratio < logSpikeMinRatio {
			return nil
		}
	}
	summary := fmt.Sprintf("%ds 内捕获 %d 条报错日志（基线 %d 条，突增 %.1f 倍）", logSpikeWindowSec, errorCount, baseline, ratio)
	if baseline == 0 {
		summary = fmt.Sprintf("%ds 内突增 %d 条报错日志（发版前基线 0 条）", logSpikeWindowSec, errorCount)
	}
	return &protocol.LogErrorSpike{
		WindowSeconds: logSpikeWindowSec,
		ErrorCount:    errorCount,
		BaselineCount: baseline,
		Ratio:         ratio,
		TopSignatures: topSigs,
		Summary:       summary,
	}
}

// checkPostDeployLogSpike scans a single recent-rollout Running Pod's last 60s logs.
// Throttled to at most once per 30s per workload so it never overloads kubelet.
func (c *K8sCollector) checkPostDeployLogSpike(
	ctx context.Context,
	pod *corev1.Pod,
	ch *protocol.ChangeContext,
	now time.Time,
) (*protocol.LogErrorSpike, string, string) {
	if ch == nil || ch.MinutesAgo < 0 || ch.MinutesAgo > postDeployScanMaxAgeMin {
		return nil, "", ""
	}
	if len(pod.Spec.Containers) == 0 {
		return nil, "", ""
	}
	container := pod.Spec.Containers[0].Name
	stateKey := pod.Namespace + "/" + ch.Workload

	st, exists := c.logSpikeStates[stateKey]
	if !exists {
		st = &logSpikeState{lastRevision: ch.Revision}
		c.logSpikeStates[stateKey] = st
	}
	// Reset baseline when a new revision rolls out so we don't carry over old spike noise.
	if st.lastRevision != ch.Revision {
		st.lastRevision = ch.Revision
		st.baselineCount = 0
		st.lastScanAt = time.Time{}
		st.cachedSpike = nil
		st.cachedExcerpt = ""
	}

	if !st.lastScanAt.IsZero() && now.Sub(st.lastScanAt) < 30*time.Second {
		return st.cachedSpike, st.cachedExcerpt, container
	}

	since := int64(logSpikeWindowSec)
	limitBytes := int64(32768)
	logCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	stream, err := c.client.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{
		Container:    container,
		SinceSeconds: &since,
		LimitBytes:   &limitBytes,
	}).Stream(logCtx)
	if err != nil {
		st.lastScanAt = now
		return nil, "", container
	}
	rawBytes, _ := io.ReadAll(io.LimitReader(stream, limitBytes))
	_ = stream.Close()

	raw := strings.TrimSpace(string(rawBytes))
	if raw == "" || strings.HasPrefix(raw, "unable to retrieve container logs") {
		st.lastScanAt = now
		st.cachedSpike = nil
		st.cachedExcerpt = ""
		return nil, "", container
	}

	errCount, topSigs, excerpt := AnalyzeLogErrors(raw)
	spike := EvaluateLogSpike(errCount, st.baselineCount, topSigs)
	st.lastScanAt = now
	if spike != nil {
		st.cachedSpike = spike
		st.cachedExcerpt = excerpt
	} else {
		// Smoothly update normal baseline only when no spike is firing.
		st.baselineCount = errCount
		st.cachedSpike = nil
		st.cachedExcerpt = ""
	}
	return st.cachedSpike, st.cachedExcerpt, container
}
