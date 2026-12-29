package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"obserai-agent-go/internal/protocol"
)

type pvcKey struct {
	ns   string
	name string
}

type pvcMetricData struct {
	used     float64
	capacity float64
	age      float64
}

type promResponse struct {
	Status string `json:"status"`
	Data   struct {
		Result []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
		} `json:"result"`
	} `json:"data"`
}

// PromClient uses a persistent HTTP keep-alive connection pool to query Prometheus.
type PromClient struct {
	baseURL string
	http    *http.Client
}

func NewPromClient(baseURL string) *PromClient {
	return &PromClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		http: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// SetTransport overrides the underlying HTTP RoundTripper (useful for custom TLS or unit tests).
func (p *PromClient) SetTransport(rt http.RoundTripper) {
	p.http.Transport = rt
}

func (p *PromClient) query(ctx context.Context, promQL string) (*promResponse, error) {
	u := p.baseURL + "/api/v1/query?query=" + url.QueryEscape(promQL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out promResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if out.Status != "success" {
		return nil, fmt.Errorf("prometheus status=%s", out.Status)
	}
	return &out, nil
}

func parsePromValue(raw []any) (float64, bool) {
	if len(raw) < 2 {
		return 0, false
	}
	s, ok := raw[1].(string)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return v, true
}

func (p *PromClient) QueryPVCMetrics(ctx context.Context, allowedNS []string) (map[pvcKey]pvcMetricData, error) {
	nsSet := make(map[string]struct{}, len(allowedNS))
	for _, ns := range allowedNS {
		nsSet[ns] = struct{}{}
	}
	result := make(map[pvcKey]pvcMetricData)
	queries := []struct {
		field string
		ql    string
	}{
		{"used", "max by(namespace,persistentvolumeclaim) (kubelet_volume_stats_used_bytes)"},
		{"capacity", "max by(namespace,persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes)"},
		{"age", "max by(namespace,persistentvolumeclaim) (time() - timestamp(kubelet_volume_stats_used_bytes))"},
	}
	for _, q := range queries {
		res, err := p.query(ctx, q.ql)
		if err != nil {
			return nil, err
		}
		for _, row := range res.Data.Result {
			ns := row.Metric["namespace"]
			pvc := row.Metric["persistentvolumeclaim"]
			if _, ok := nsSet[ns]; !ok || pvc == "" {
				continue
			}
			val, ok := parsePromValue(row.Value)
			if !ok {
				continue
			}
			k := pvcKey{ns: ns, name: pvc}
			// Only the first query (used bytes) establishes a sample.
			// Capacity or age alone must never manufacture a fresh 0% reading.
			entry, exists := result[k]
			if !exists && q.field != "used" {
				continue
			}
			switch q.field {
			case "used":
				entry.used = val
				entry.age = 1e9 // stale until the timestamp query succeeds
			case "capacity":
				entry.capacity = val
			case "age":
				entry.age = val
			}
			result[k] = entry
		}
	}
	return result, nil
}

// QueryNodeDisks queries node-exporter filesystem space and inode usage with PromQL-safe regexes.
func (p *PromClient) QueryNodeDisks(ctx context.Context, ipToNode map[string]string) ([]protocol.NodeDisk, error) {
	// Zero backslashes so both Prometheus v2 and v3 parse cleanly.
	// Exclude per-Pod/CSI sub-mounts under /var/lib/kubelet/(pods|plugins) while preserving any host disk mounted at /var/lib/kubelet itself.
	fsFilter := `fstype!~"tmpfs|overlay|squashfs|proc|sysfs|ramfs|devtmpfs|nsfs|autofs|tracefs|cgroup.*|fuse.*",mountpoint!~"/proc(/.*)?|/sys(/.*)?|/dev(/.*)?|/run(/.*)?|/snap(/.*)?|/boot(/.*)?|/etc/(hosts|hostname|resolv.conf)|/var/lib/kubelet/(pods|plugins)(/.*)?|/var/lib/docker/(overlay2|containers)(/.*)?"`
	queries := []struct {
		field string
		ql    string
	}{
		{"avail", fmt.Sprintf("min by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_avail_bytes{%s})", fsFilter)},
		{"size", fmt.Sprintf("max by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_size_bytes{%s})", fsFilter)},
		{"age", fmt.Sprintf("max by(instance,node,nodename,device,mountpoint,fstype) (time() - timestamp(node_filesystem_avail_bytes{%s}))", fsFilter)},
		{"files_free", fmt.Sprintf("min by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_files_free{%s})", fsFilter)},
		{"files", fmt.Sprintf("max by(instance,node,nodename,device,mountpoint,fstype) (node_filesystem_files{%s})", fsFilter)},
	}

	type diskAccum struct {
		node, instance, mountpoint, device, fstype string
		avail, size, age, filesFree, files         float64
		hasAvail, hasFilesFree                     bool
	}
	type diskKey struct{ node, mp string }
	acc := make(map[diskKey]*diskAccum)

	for _, q := range queries {
		res, err := p.query(ctx, q.ql)
		if err != nil {
			return nil, err
		}
		for _, row := range res.Data.Result {
			mp := row.Metric["mountpoint"]
			if mp == "" {
				continue
			}
			inst := row.Metric["instance"]
			hostIP := strings.Split(inst, ":")[0]
			nodeName := row.Metric["node"]
			if nodeName == "" {
				nodeName = ipToNode[hostIP]
			}
			if nodeName == "" {
				nodeName = row.Metric["nodename"]
			}
			if nodeName == "" {
				nodeName = hostIP
			}
			if nodeName == "" {
				nodeName = "unknown"
			}
			val, ok := parsePromValue(row.Value)
			if !ok {
				continue
			}
			k := diskKey{node: nodeName, mp: mp}
			e, exists := acc[k]
			if !exists {
				e = &diskAccum{
					node:       nodeName,
					instance:   inst,
					mountpoint: mp,
					device:     row.Metric["device"],
					fstype:     row.Metric["fstype"],
					age:        1e9,
				}
				acc[k] = e
			}
			switch q.field {
			case "avail":
				e.avail = val
				e.hasAvail = true
			case "size":
				e.size = val
			case "age":
				e.age = val
			case "files_free":
				e.filesFree = val
				e.hasFilesFree = true
			case "files":
				e.files = val
			}
		}
	}

	disks := make([]protocol.NodeDisk, 0, len(acc))
	for _, e := range acc {
		if e.size <= 0 || !e.hasAvail {
			continue
		}
		used := math.Max(0, e.size-e.avail)
		pct := math.Round(used/e.size*10000) / 100
		var inodePct *float64
		if e.files > 0 && e.hasFilesFree {
			v := math.Round(math.Max(0, e.files-e.filesFree)/e.files*10000) / 100
			inodePct = &v
		}
		var agePtr *float64
		if e.age < 1e8 {
			a := math.Round(e.age*10) / 10
			agePtr = &a
		}
		disks = append(disks, protocol.NodeDisk{
			Node:         e.node,
			Instance:     e.instance,
			Mountpoint:   e.mountpoint,
			Device:       e.device,
			FSType:       e.fstype,
			IsDataDisk:   e.mountpoint != "/",
			Used:         int64(used),
			Avail:        int64(e.avail),
			Capacity:     int64(e.size),
			Percent:      pct,
			InodePercent: inodePct,
			Age:          agePtr,
			Fresh:        e.age < 120,
		})
	}
	sort.Slice(disks, func(i, j int) bool {
		if disks[i].Percent != disks[j].Percent {
			return disks[i].Percent > disks[j].Percent
		}
		return disks[i].Node < disks[j].Node
	})
	return disks, nil
}

// QueryGPUXidIncidents optionally checks DCGM_FI_DEV_XID_ERRORS > 0 for GPU clusters.
// If DCGM Exporter is not deployed, Prometheus returns empty results with zero errors.
func (p *PromClient) QueryGPUXidIncidents(ctx context.Context, ipToNode map[string]string) []protocol.Incident {
	res, err := p.query(ctx, "DCGM_FI_DEV_XID_ERRORS > 0")
	if err != nil || res == nil {
		return nil
	}
	var out []protocol.Incident
	for _, row := range res.Data.Result {
		val, ok := parsePromValue(row.Value)
		if !ok || val <= 0 {
			continue
		}
		inst := row.Metric["instance"]
		hostIP := strings.Split(inst, ":")[0]
		nodeName := row.Metric["Hostname"]
		if mapped := ipToNode[hostIP]; mapped != "" {
			nodeName = mapped
		}
		if nodeName == "" {
			nodeName = hostIP
		}
		gpuIdx := row.Metric["gpu"]
		model := row.Metric["modelName"]
		out = append(out, protocol.Incident{
			Kind:      "Node",
			Namespace: "_cluster",
			Name:      nodeName,
			Reason:    fmt.Sprintf("GPU Xid=%d (%s gpu=%s)", int(val), model, gpuIdx),
		})
	}
	return out
}
