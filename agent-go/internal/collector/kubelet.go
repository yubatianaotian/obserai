package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"

	"obserai-agent-go/internal/protocol"
)

type kubeletSummary struct {
	Node struct {
		FS      *kubeletFS `json:"fs"`
		Runtime struct {
			ImageFS *kubeletFS `json:"imageFs"`
		} `json:"runtime"`
	} `json:"node"`
	Pods []struct {
		Volume []struct {
			kubeletFS
			PVCRef *struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"pvcRef"`
		} `json:"volume"`
	} `json:"pods"`
}

type kubeletFS struct {
	AvailableBytes *int64 `json:"availableBytes"`
	CapacityBytes  *int64 `json:"capacityBytes"`
	InodesFree     *int64 `json:"inodesFree"`
	Inodes         *int64 `json:"inodes"`
}

// QueryKubeletSummary provides zero-footprint node & PVC disk monitoring via K8s native
// /api/v1/nodes/<name>/proxy/stats/summary when Prometheus is not deployed in the cluster.
func (c *K8sCollector) QueryKubeletSummary(ctx context.Context, nodes []protocol.NodeSummary) (map[pvcKey]pvcMetricData, []protocol.NodeDisk, error) {
	pvcMetrics := make(map[pvcKey]pvcMetricData)
	var disks []protocol.NodeDisk
	obsSet := make(map[string]struct{}, len(c.ceiling.ObserveNamespaces))
	for _, ns := range c.ceiling.ObserveNamespaces {
		obsSet[ns] = struct{}{}
	}

	for _, n := range nodes {
		if n.Name == "" {
			continue
		}
		raw, err := c.client.CoreV1().RESTClient().Get().
			AbsPath("/api/v1/nodes", n.Name, "proxy/stats/summary").
			DoRaw(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("node %s summary: %w", n.Name, err)
		}
		var sum kubeletSummary
		if err := json.Unmarshal(raw, &sum); err != nil {
			return nil, nil, err
		}

		seenCaps := make(map[int64]struct{})
		addFS := func(fs *kubeletFS, mp string, isData bool) {
			if fs == nil || fs.CapacityBytes == nil || fs.AvailableBytes == nil || *fs.CapacityBytes <= 0 {
				return
			}
			capB := *fs.CapacityBytes
			availB := *fs.AvailableBytes
			usedB := capB - availB
			if usedB < 0 {
				usedB = 0
			}
			pct := math.Round(float64(usedB)/float64(capB)*10000) / 100
			var inodePct *float64
			if fs.Inodes != nil && fs.InodesFree != nil && *fs.Inodes > 0 {
				v := math.Round(float64(maxInt64(0, *fs.Inodes-*fs.InodesFree))/float64(*fs.Inodes)*10000) / 100
				inodePct = &v
			}
			zero := 0.0
			disks = append(disks, protocol.NodeDisk{
				Node:         n.Name,
				Instance:     n.IP,
				Mountpoint:   mp,
				Device:       "kubelet-summary",
				FSType:       "kubelet",
				IsDataDisk:   isData,
				Used:         usedB,
				Avail:        availB,
				Capacity:     capB,
				Percent:      pct,
				InodePercent: inodePct,
				Age:          &zero,
				Fresh:        true,
			})
			seenCaps[capB] = struct{}{}
		}

		addFS(sum.Node.FS, "/", false)
		if sum.Node.Runtime.ImageFS != nil && sum.Node.Runtime.ImageFS.CapacityBytes != nil {
			if _, dup := seenCaps[*sum.Node.Runtime.ImageFS.CapacityBytes]; !dup {
				addFS(sum.Node.Runtime.ImageFS, "/var/lib/containerd (imagefs)", true)
			}
		}

		dataIdx := 0
		for _, pod := range sum.Pods {
			for _, vol := range pod.Volume {
				if vol.PVCRef == nil || vol.PVCRef.Namespace == "" || vol.PVCRef.Name == "" {
					continue // skip secret / emptyDir / projected tmpfs volumes
				}
				if vol.CapacityBytes == nil || vol.AvailableBytes == nil || *vol.CapacityBytes <= 0 {
					continue
				}
				capB := *vol.CapacityBytes
				usedB := maxInt64(0, capB-*vol.AvailableBytes)
				if _, ok := obsSet[vol.PVCRef.Namespace]; ok {
					pvcMetrics[pvcKey{ns: vol.PVCRef.Namespace, name: vol.PVCRef.Name}] = pvcMetricData{
						used:     float64(usedB),
						capacity: float64(capB),
						age:      0,
					}
				}
				if _, dup := seenCaps[capB]; !dup {
					dataIdx++
					mp := "/data"
					if dataIdx > 1 {
						mp = fmt.Sprintf("/data-%d", dataIdx)
					}
					fsCopy := vol.kubeletFS
					addFS(&fsCopy, mp, true)
				}
			}
		}
	}

	sort.Slice(disks, func(i, j int) bool {
		if disks[i].Percent != disks[j].Percent {
			return disks[i].Percent > disks[j].Percent
		}
		return disks[i].Node < disks[j].Node
	})
	return pvcMetrics, disks, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
