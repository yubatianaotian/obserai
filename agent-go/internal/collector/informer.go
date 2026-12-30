package collector

import (
	"context"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	appslisters "k8s.io/client-go/listers/apps/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	storagelisters "k8s.io/client-go/listers/storage/v1"
	"k8s.io/client-go/tools/cache"

	"obserai-agent-go/internal/protocol"
	"obserai-agent-go/internal/redact"
	"obserai-agent-go/internal/remediate"
)

type nsInformers struct {
	factory informers.SharedInformerFactory
	pods    corelisters.PodLister
	pvcs    corelisters.PersistentVolumeClaimLister
	events  corelisters.EventLister
	rs      appslisters.ReplicaSetLister
	deploys appslisters.DeploymentLister
	syncs   []cache.InformerSynced
}

// K8sCollector maintains in-memory List-Watch Informer caches instead of polling kube-apiserver.
type K8sCollector struct {
	client         kubernetes.Interface
	ceiling        protocol.LocalCeiling
	envID          string
	prom           *PromClient
	promURL        string
	nsCaches       map[string]*nsInformers
	clusterFac     informers.SharedInformerFactory
	nodes          corelisters.NodeLister
	scs            storagelisters.StorageClassLister
	synced         bool
	argoCache      []protocol.ArgoCDSyncInfo
	argoNextFetch  time.Time
	argoTestApps   []protocol.ArgoCDSyncInfo
	logSpikeStates map[string]*logSpikeState
}

func NewK8sCollector(client kubernetes.Interface, envID string, ceiling protocol.LocalCeiling, promURL string) *K8sCollector {
	c := &K8sCollector{
		client:         client,
		ceiling:        ceiling,
		envID:          envID,
		promURL:        strings.TrimRight(strings.TrimSpace(promURL), "/"),
		nsCaches:       make(map[string]*nsInformers),
		logSpikeStates: make(map[string]*logSpikeState),
	}
	if c.promURL != "" {
		c.prom = NewPromClient(c.promURL)
	}

	// Cluster-scoped informers (Nodes + StorageClasses)
	c.clusterFac = informers.NewSharedInformerFactory(client, 5*time.Minute)
	c.nodes = c.clusterFac.Core().V1().Nodes().Lister()
	c.scs = c.clusterFac.Storage().V1().StorageClasses().Lister()

	// Per-namespace informers strictly respecting observe_namespaces RBAC boundary
	for _, ns := range ceiling.ObserveNamespaces {
		fac := informers.NewSharedInformerFactoryWithOptions(client, 5*time.Minute, informers.WithNamespace(ns))
		ni := &nsInformers{
			factory: fac,
			pods:    fac.Core().V1().Pods().Lister(),
			pvcs:    fac.Core().V1().PersistentVolumeClaims().Lister(),
			events:  fac.Core().V1().Events().Lister(),
			rs:      fac.Apps().V1().ReplicaSets().Lister(),
			deploys: fac.Apps().V1().Deployments().Lister(),
		}
		ni.syncs = []cache.InformerSynced{
			fac.Core().V1().Pods().Informer().HasSynced,
			fac.Core().V1().PersistentVolumeClaims().Informer().HasSynced,
			fac.Core().V1().Events().Informer().HasSynced,
			fac.Apps().V1().ReplicaSets().Informer().HasSynced,
			fac.Apps().V1().Deployments().Informer().HasSynced,
		}
		c.nsCaches[ns] = ni
	}
	return c
}

// Start launches all List-Watch informers and waits up to 20s for initial cache sync.
func (c *K8sCollector) Start(ctx context.Context) {
	c.clusterFac.Start(ctx.Done())
	for _, ni := range c.nsCaches {
		ni.factory.Start(ctx.Done())
	}

	syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var allSyncs []cache.InformerSynced
	allSyncs = append(allSyncs,
		c.clusterFac.Core().V1().Nodes().Informer().HasSynced,
		c.clusterFac.Storage().V1().StorageClasses().Informer().HasSynced,
	)
	for _, ni := range c.nsCaches {
		allSyncs = append(allSyncs, ni.syncs...)
	}
	c.synced = cache.WaitForCacheSync(syncCtx.Done(), allSyncs...)
}

// Collect builds a full ObserAI v0.2.0 Report directly from in-memory Informer caches + disk metrics.
func (c *K8sCollector) Collect(ctx context.Context, pendingActions, policyRevision int) (*protocol.Report, *remediate.Snapshot) {
	var (
		errorsList []protocol.CollectorError
		summaries  []protocol.PodSummary
		incidents  []protocol.Incident
		pvcInv     []protocol.PVCItem
		volumes    []protocol.VolumeMetric
		warnEvents []protocol.WarningEvent
		nodesOut   []protocol.NodeSummary
		scOut      []protocol.StorageClassInfo
	)
	snap := &remediate.Snapshot{
		PodsByUID:      make(map[string]*corev1.Pod),
		PVCsByUID:      make(map[string]*corev1.PersistentVolumeClaim),
		Deployments:    make(map[string]*appsv1.Deployment),
		ReplicaSets:    make(map[string]*appsv1.ReplicaSet),
		StorageClasses: make(map[string]*storagev1.StorageClass),
	}
	ipToNode := make(map[string]string)

	// 1. StorageClasses from cache
	scMap := snap.StorageClasses
	if scList, err := c.scs.List(labels.Everything()); err != nil {
		errorsList = append(errorsList, protocol.CollectorError{Source: "storageclasses", Error: redact.Text(err.Error())})
	} else {
		for _, sc := range scList {
			scMap[sc.Name] = sc
			exp := sc.AllowVolumeExpansion != nil && *sc.AllowVolumeExpansion
			scOut = append(scOut, protocol.StorageClassInfo{Name: sc.Name, Expandable: exp})
		}
	}

	// 2. Nodes from cache (Ready, DiskPressure, MemoryPressure, PIDPressure, GPUCount)
	if nodeList, err := c.nodes.List(labels.Everything()); err != nil {
		errorsList = append(errorsList, protocol.CollectorError{Source: "nodes", Error: redact.Text(err.Error())})
	} else {
		for _, n := range nodeList {
			ns := summarizeNode(n)
			if ns.IP != "" {
				ipToNode[ns.IP] = ns.Name
			}
			ipToNode[ns.Name] = ns.Name
			nodesOut = append(nodesOut, ns)

			var bad []string
			if !ns.Ready {
				bad = append(bad, "NotReady")
			}
			if ns.DiskPressure {
				bad = append(bad, "DiskPressure")
			}
			if ns.MemoryPressure {
				bad = append(bad, "MemoryPressure")
			}
			if ns.PIDPressure {
				bad = append(bad, "PIDPressure")
			}
			if len(bad) > 0 {
				nodeCopy := ns
				incidents = append(incidents, protocol.Incident{
					Kind:      "Node",
					Namespace: "_cluster",
					Name:      ns.Name,
					Reason:    strings.Join(bad, "/"),
					Node:      &nodeCopy,
				})
			}
		}
	}

	// 3. Collect Disk & PVC Metrics (Prometheus primary, Kubelet /stats/summary zero-footprint fallback)
	var (
		pvcMetrics map[pvcKey]pvcMetricData
		nodeDisks  []protocol.NodeDisk
	)
	if c.prom != nil {
		var err error
		pvcMetrics, err = c.prom.QueryPVCMetrics(ctx, c.ceiling.ObserveNamespaces)
		if err != nil {
			pvcMetrics = map[pvcKey]pvcMetricData{}
			errorsList = append(errorsList, protocol.CollectorError{Source: "prometheus-pvc", Error: redact.Text(err.Error())})
		}
		nodeDisks, err = c.prom.QueryNodeDisks(ctx, ipToNode)
		if err != nil {
			nodeDisks = nil
			errorsList = append(errorsList, protocol.CollectorError{Source: "prometheus-node-disk", Error: redact.Text(err.Error())})
		}
		// Optional GPU Xid error check (no-op if cluster has no DCGM exporter)
		if xidIncidents := c.prom.QueryGPUXidIncidents(ctx, ipToNode); len(xidIncidents) > 0 {
			incidents = append(incidents, xidIncidents...)
		}
	} else {
		var err error
		pvcMetrics, nodeDisks, err = c.QueryKubeletSummary(ctx, nodesOut)
		if err != nil {
			pvcMetrics = map[pvcKey]pvcMetricData{}
			nodeDisks = nil
			errorsList = append(errorsList, protocol.CollectorError{Source: "kubelet-summary", Error: redact.Text(err.Error())})
		}
	}

	for i := range nodeDisks {
		d := nodeDisks[i]
		inodeVal := 0.0
		if d.InodePercent != nil {
			inodeVal = *d.InodePercent
		}
		if d.Percent >= 75 || inodeVal >= 80 {
			pct := d.Percent
			diskCopy := d
			incidents = append(incidents, protocol.Incident{
				Kind:         "NodeDisk",
				Namespace:    "_cluster",
				Name:         d.Node + ":" + d.Mountpoint,
				Reason:       "节点磁盘/Inode使用率偏高",
				Percent:      &pct,
				InodePercent: d.InodePercent,
				Disk:         &diskCopy,
			})
		}
	}

	// 4. Per-namespace Pods, PVCs, Warning Events, and Deployment Change Correlation from Informer caches
	now := time.Now()
	argoApps := c.queryArgoCDApps(ctx, now)
	var recentChanges []protocol.ChangeContext
	diagCount := 0
	for _, ns := range c.ceiling.ObserveNamespaces {
		ni := c.nsCaches[ns]
		if ni == nil {
			continue
		}

		rsMap := make(map[string]*appsv1.ReplicaSet)
		if rsList, err := ni.rs.ReplicaSets(ns).List(labels.Everything()); err == nil {
			for _, r := range rsList {
				rsMap[r.Name] = r
				snap.ReplicaSets[ns+"/"+r.Name] = r
			}
		}
		depMap := make(map[string]*appsv1.Deployment)
		if dList, err := ni.deploys.Deployments(ns).List(labels.Everything()); err == nil {
			for _, d := range dList {
				depMap[d.Name] = d
				snap.Deployments[ns+"/"+d.Name] = d
			}
		}
		depChanges := buildDeploymentChanges(ns, depMap, rsMap, argoApps, now)
		for _, ch := range depChanges {
			recentChanges = append(recentChanges, *ch)
		}

		// Pods
		scannedSpikeDeploy := make(map[string]bool)
		if podList, err := ni.pods.Pods(ns).List(labels.Everything()); err != nil {
			errorsList = append(errorsList, protocol.CollectorError{Source: ns, Error: redact.Text(err.Error())})
		} else {
			for _, pod := range podList {
				if pod.DeletionTimestamp != nil {
					continue
				}
				snap.Pods = append(snap.Pods, pod)
				snap.PodsByUID[string(pod.UID)] = pod
				sum := summarizePod(pod)
				sum.OptIn = c.isAuthorized(pod, rsMap, depMap)
				summaries = append(summaries, sum)

				if sum.Phase == string(corev1.PodSucceeded) {
					continue
				}
				if sum.Ready {
					// Silent regression detection: for healthy Running Pods belonging to a
					// recently deployed Deployment (<=30m, max 1 sampled Pod per Deployment, max 4 per cycle),
					// scan last 60s logs for sudden ERROR/Exception/5xx spikes.
					if depName := resolvePodDeployment(pod, rsMap); depName != "" && !scannedSpikeDeploy[depName] && len(scannedSpikeDeploy) < 4 {
						if ch, ok := depChanges[depName]; ok && ch.MinutesAgo >= 0 && ch.MinutesAgo <= postDeployScanMaxAgeMin && ch.PrevRevision != "" {
							// Only sample Pods owned by the NEWEST ReplicaSet (avoid scanning old RS pods during rolling update)
							if isPodOnRevision(pod, rsMap, ch.Revision) {
								scannedSpikeDeploy[depName] = true
								if spike, excerpt, container := c.checkPostDeployLogSpike(ctx, pod, ch, now); spike != nil {
									ready := true
									restarts := sum.Restarts
									chCopy := *ch
									incidents = append(incidents, protocol.Incident{
										Kind:      "Pod",
										Resources: sum.Resources,
										Namespace: sum.Namespace,
										Name:      sum.Name,
										UID:       sum.UID,
										Phase:     sum.Phase,
										Ready:     &ready,
										Restarts:  &restarts,
										OptIn:     sum.OptIn,
										Reason:    "PostDeployLogErrorSpike",
										Diagnostics: &protocol.PodDiagnostics{
											Container:    container,
											LogSource:    "log-spike-60s",
											LogExcerpt:   excerpt,
											RecentChange: &chCopy,
											ErrorSpike:   spike,
										},
									})
								}
							}
						}
					}
					continue
				}
				reason := podFailureReason(pod, sum.Phase)
				if podInStartupGrace(pod, reason, sum.Restarts, now) {
					continue
				}
				ready := sum.Ready
				restarts := sum.Restarts
				inc := protocol.Incident{
					Kind:      "Pod",
					Resources: sum.Resources,
					Namespace: sum.Namespace,
					Name:      sum.Name,
					UID:       sum.UID,
					Phase:     sum.Phase,
					Ready:     &ready,
					Restarts:  &restarts,
					OptIn:     sum.OptIn,
					Reason:    reason,
				}
				var diag *protocol.PodDiagnostics
				if diagCount < 3 {
					if d := c.fetchPodDiagnostics(ctx, pod); d != nil {
						diag = d
						diagCount++
					}
				}
				if depName := resolvePodDeployment(pod, rsMap); depName != "" {
					if ch, ok := depChanges[depName]; ok {
						if diag == nil {
							diag = &protocol.PodDiagnostics{}
						}
						chCopy := *ch
						diag.RecentChange = &chCopy
					}
				}
				if diag != nil {
					inc.Diagnostics = diag
				}
				incidents = append(incidents, inc)
			}
		}

		// PVCs
		if pvcList, err := ni.pvcs.PersistentVolumeClaims(ns).List(labels.Everything()); err == nil {
			for _, pvc := range pvcList {
				snap.PVCsByUID[string(pvc.UID)] = pvc
				scName := ""
				if pvc.Spec.StorageClassName != nil {
					scName = *pvc.Spec.StorageClassName
				}
				sc := scMap[scName]
				expandable := sc != nil && sc.AllowVolumeExpansion != nil && *sc.AllowVolumeExpansion
				reqStr := ""
				if q, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; ok {
					reqStr = q.String()
				}
				capStr := ""
				if q, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok {
					capStr = q.String()
				}
				item := protocol.PVCItem{
					Namespace:    pvc.Namespace,
					Name:         pvc.Name,
					UID:          string(pvc.UID),
					Requested:    reqStr,
					Capacity:     capStr,
					Phase:        string(pvc.Status.Phase),
					StorageClass: scName,
					Expandable:   expandable,
					OptIn:        pvc.Labels["obserai.io/auto"] == "true",
				}
				pvcInv = append(pvcInv, item)

				if m, ok := pvcMetrics[pvcKey{ns: pvc.Namespace, name: pvc.Name}]; ok && m.capacity > 0 {
					pct := math.Round(m.used/m.capacity*10000) / 100
					volumes = append(volumes, protocol.VolumeMetric{
						PVCItem:  item,
						Used:     m.used,
						Capacity: m.capacity,
						Age:      m.age,
						Percent:  pct,
						Basis:    "kubelet_volume_stats",
						Fresh:    m.age < 120,
					})
					// Skip local-path/local-storage/hostpath PVC incidents (covered by node_disk_usage)
					if pct >= 70 && !isSharedLocalSC(scName) {
						pCopy := pct
						incidents = append(incidents, protocol.Incident{
							Kind:      "PVC",
							Namespace: item.Namespace,
							Name:      item.Name,
							UID:       item.UID,
							OptIn:     item.OptIn,
							Reason:    "PVC容量接近上限",
							Percent:   &pCopy,
							Metric: &protocol.MetricSummary{
								Used:     m.used,
								Capacity: m.capacity,
								Age:      m.age,
							},
						})
					}
				}
			}
		}

		// Warning Events
		if evList, err := ni.events.Events(ns).List(labels.Everything()); err == nil {
			for _, ev := range evList {
				if ev.Type != corev1.EventTypeWarning {
					continue
				}
				ts := eventTimestamp(ev)
				warnEvents = append(warnEvents, protocol.WarningEvent{
					Namespace:  ns,
					Reason:     ev.Reason,
					Object:     ev.InvolvedObject.Name,
					ObjectUID:  string(ev.InvolvedObject.UID),
					ObjectKind: ev.InvolvedObject.Kind,
					Message:    redact.Text(ev.Message),
					LastSeen:   ts,
				})
			}
		}
	}

	sort.Slice(warnEvents, func(i, j int) bool {
		return warnEvents[i].LastSeen > warnEvents[j].LastSeen
	})
	if len(warnEvents) > 100 {
		warnEvents = warnEvents[:100]
	}
	if len(summaries) > 1000 {
		summaries = summaries[:1000]
	}
	if len(nodeDisks) > 500 {
		nodeDisks = nodeDisks[:500]
	}

	// Ensure non-nil slices so JSON marshals as [] instead of null
	if summaries == nil {
		summaries = []protocol.PodSummary{}
	}
	if pvcInv == nil {
		pvcInv = []protocol.PVCItem{}
	}
	if volumes == nil {
		volumes = []protocol.VolumeMetric{}
	}
	if nodesOut == nil {
		nodesOut = []protocol.NodeSummary{}
	}
	if nodeDisks == nil {
		nodeDisks = []protocol.NodeDisk{}
	}
	if incidents == nil {
		incidents = []protocol.Incident{}
	}
	if warnEvents == nil {
		warnEvents = []protocol.WarningEvent{}
	}
	if errorsList == nil {
		errorsList = []protocol.CollectorError{}
	}
	if scOut == nil {
		scOut = []protocol.StorageClassInfo{}
	}

	// Append standalone ArgoCD recent syncs not already covered by a watched Deployment
	seenArgo := make(map[string]bool)
	for _, ch := range recentChanges {
		if ch.ArgoCD != nil {
			seenArgo[ch.ArgoCD.AppName] = true
		}
	}
	for _, a := range argoApps {
		if seenArgo[a.AppName] || a.MinutesAgo < 0 {
			continue
		}
		aCopy := a
		cmd := ""
		if a.PrevHistoryID > 0 {
			cmd = fmt.Sprintf("argocd app rollback %s %d", a.AppName, a.PrevHistoryID)
		}
		recentChanges = append(recentChanges, protocol.ChangeContext{
			Kind:         "ArgoCD",
			Namespace:    a.DestNamespace,
			Workload:     a.AppName,
			Revision:     a.Revision,
			PrevRevision: a.PrevRevision,
			DeployedAt:   a.DeployedAt,
			MinutesAgo:   a.MinutesAgo,
			ArgoCD:       &aCopy,
			Summary:      fmt.Sprintf("%s ArgoCD 同步 %s (%s)", formatMinutesAgo(a.MinutesAgo), a.AppName, a.Revision),
			RollbackCmd:  cmd,
		})
	}
	sort.Slice(recentChanges, func(i, j int) bool {
		return recentChanges[i].MinutesAgo < recentChanges[j].MinutesAgo
	})
	if len(recentChanges) > 20 {
		recentChanges = recentChanges[:20]
	}

	report := &protocol.Report{
		Version:       protocol.Version,
		Environment:   c.envID,
		PodCount:      len(summaries),
		Pods:          summaries,
		PVCInventory:  pvcInv,
		Volumes:       volumes,
		Nodes:         nodesOut,
		NodeDisks:     nodeDisks,
		Incidents:     incidents,
		RecentChanges: recentChanges,
		WarningEvents: warnEvents,
		Errors:        errorsList,
		Capabilities: protocol.Capabilities{
			AIDecisionGate:     true,
			NodeDiskMonitoring: true,
			ChangeCorrelation:  true,
			LogSpikeDetection:  true,
			AgentRuntime:       "go-informer",
			Demo:               c.ceiling.Demo,
			LocalCeiling:       c.ceiling,
			StorageClasses:     scOut,
		},
		ControllerStatus: protocol.ControllerStatus{
			Pending:        pendingActions,
			PolicyRevision: policyRevision,
		},
		Proposals: []any{},
		Audit:     []protocol.AuditEvent{},
		Acks:      []protocol.CommandAck{},
	}
	return report, snap
}

func summarizeNode(n *corev1.Node) protocol.NodeSummary {
	ns := protocol.NodeSummary{
		Name:          n.Name,
		Unschedulable: n.Spec.Unschedulable,
	}
	for _, addr := range n.Status.Addresses {
		if addr.Type == corev1.NodeInternalIP {
			ns.IP = addr.Address
			break
		}
	}
	for _, cond := range n.Status.Conditions {
		switch cond.Type {
		case corev1.NodeReady:
			ns.Ready = cond.Status == corev1.ConditionTrue
		case corev1.NodeDiskPressure:
			ns.DiskPressure = cond.Status == corev1.ConditionTrue
		case corev1.NodeMemoryPressure:
			ns.MemoryPressure = cond.Status == corev1.ConditionTrue
		case corev1.NodePIDPressure:
			ns.PIDPressure = cond.Status == corev1.ConditionTrue
		}
	}
	if gpuQ, ok := n.Status.Allocatable[corev1.ResourceName("nvidia.com/gpu")]; ok {
		ns.GPUCount = gpuQ.Value()
	}
	return ns
}

func summarizePod(pod *corev1.Pod) protocol.PodSummary {
	var restarts int32
	allReady := len(pod.Status.ContainerStatuses) > 0
	for _, cs := range pod.Status.ContainerStatuses {
		restarts += cs.RestartCount
		if !cs.Ready {
			allReady = false
		}
	}
	condReady := false
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			condReady = true
			break
		}
	}
	refs := &protocol.PodResources{NodeName: pod.Spec.NodeName}
	seen := make(map[string]bool)
	for _, volume := range pod.Spec.Volumes {
		claim := volume.PersistentVolumeClaim
		if claim != nil && claim.ClaimName != "" && !seen[claim.ClaimName] {
			refs.PVCClaims = append(refs.PVCClaims, claim.ClaimName)
			seen[claim.ClaimName] = true
		}
	}
	return protocol.PodSummary{
		Resources: refs,
		Namespace: pod.Namespace,
		Name:      pod.Name,
		UID:       string(pod.UID),
		Phase:     string(pod.Status.Phase),
		Ready:     allReady && condReady && pod.DeletionTimestamp == nil,
		Restarts:  restarts,
		OptIn:     pod.Labels["obserai.io/auto"] == "true",
	}
}

func podFailureReason(pod *corev1.Pod, phase string) string {
	now := time.Now()
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.LastTerminationState.Terminated != nil &&
			cs.LastTerminationState.Terminated.Reason == "OOMKilled" &&
			now.Sub(cs.LastTerminationState.Terminated.FinishedAt.Time) < 30*time.Minute {
			return "OOMKilled（持续异常，需评估内存）"
		}
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
			return cs.State.Waiting.Reason
		}
	}
	if phase == string(corev1.PodRunning) {
		return "ProbeNotReady"
	}
	if phase != "" {
		return phase
	}
	return "NotReady"
}

const (
	minPodStartupGrace = 30 * time.Second
	maxPodStartupGrace = 300 * time.Second
)

func probeBudgetSeconds(p *corev1.Probe) int32 {
	if p == nil {
		return 0
	}
	period := p.PeriodSeconds
	if period <= 0 {
		period = 10
	}
	threshold := p.FailureThreshold
	if threshold <= 0 {
		threshold = 3
	}
	return p.InitialDelaySeconds + period*threshold
}

func podStartupGraceDuration(pod *corev1.Pod) time.Duration {
	var maxSec int32
	for _, ctr := range pod.Spec.Containers {
		sec := probeBudgetSeconds(ctr.StartupProbe) + probeBudgetSeconds(ctr.ReadinessProbe)
		if sec > maxSec {
			maxSec = sec
		}
	}
	grace := time.Duration(maxSec) * time.Second
	if grace < minPodStartupGrace {
		grace = minPodStartupGrace
	}
	if grace > maxPodStartupGrace {
		grace = maxPodStartupGrace
	}
	return grace
}

// podInStartupGrace returns true when a brand-new Running Pod (restarts == 0) is still
// inside its normal Kubernetes startupProbe/readinessProbe warm-up window, so rolling
// restarts and deployments do not trigger transient ProbeNotReady incidents.
func podInStartupGrace(pod *corev1.Pod, reason string, restarts int32, now time.Time) bool {
	if reason != "ProbeNotReady" || restarts > 0 {
		return false
	}
	var startTime time.Time
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.LastTerminationState.Terminated != nil || cs.State.Terminated != nil {
			return false
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
			return false
		}
		if cs.Ready {
			continue
		}
		// Kubelet explicitly marks Started=false while startupProbe has not completed yet.
		if cs.Started != nil && !*cs.Started {
			return true
		}
		if cs.State.Running != nil && !cs.State.Running.StartedAt.IsZero() {
			if startTime.IsZero() || cs.State.Running.StartedAt.Time.After(startTime) {
				startTime = cs.State.Running.StartedAt.Time
			}
		}
	}
	if startTime.IsZero() && pod.Status.StartTime != nil && !pod.Status.StartTime.IsZero() {
		startTime = pod.Status.StartTime.Time
	}
	if startTime.IsZero() && !pod.CreationTimestamp.IsZero() {
		startTime = pod.CreationTimestamp.Time
	}
	if startTime.IsZero() {
		return false
	}
	elapsed := now.Sub(startTime)
	if elapsed < 0 {
		elapsed = 0
	}
	return elapsed < podStartupGraceDuration(pod)
}

func isSidecarContainer(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "daprd",
		"istio-proxy",
		"istio-init",
		"envoy",
		"linkerd-proxy",
		"vault-agent",
		"fluent-bit",
		"fluentd",
		"filebeat",
		"logtail",
		"otel-collector",
		"jaeger-agent",
		"cloud-sql-proxy",
		"sql-proxy",
		"aws-xray-daemon",
		"datadog-agent":
		return true
	default:
		return false
	}
}

func containerHasErrorState(cs corev1.ContainerStatus) bool {
	if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
		return true
	}
	if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
		return true
	}
	if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.ExitCode != 0 {
		return true
	}
	return false
}

// selectDiagnosticContainer prefers an unready business container over infrastructure
// sidecars (such as daprd or istio-proxy), falling back to a sidecar only when it is
// the failing container itself.
func selectDiagnosticContainer(pod *corev1.Pod) *corev1.ContainerStatus {
	statuses := pod.Status.ContainerStatuses
	if len(statuses) == 0 {
		return nil
	}
	var best *corev1.ContainerStatus
	bestScore := -1
	for i := range statuses {
		cs := &statuses[i]
		score := 0
		if !cs.Ready {
			score += 100
		}
		if !isSidecarContainer(cs.Name) {
			score += 20
		}
		if containerHasErrorState(*cs) {
			score += 10
		}
		if cs.RestartCount > 0 {
			score += 5
		}
		if score > bestScore {
			bestScore = score
			best = cs
		}
	}
	return best
}

func selectPrimaryContainer(pod *corev1.Pod) string {
	for _, ctr := range pod.Spec.Containers {
		if !isSidecarContainer(ctr.Name) {
			return ctr.Name
		}
	}
	if len(pod.Spec.Containers) > 0 {
		return pod.Spec.Containers[0].Name
	}
	return ""
}

func (c *K8sCollector) fetchPodDiagnostics(ctx context.Context, pod *corev1.Pod) *protocol.PodDiagnostics {
	target := selectDiagnosticContainer(pod)
	if target == nil {
		return nil
	}

	diag := &protocol.PodDiagnostics{Container: target.Name}
	term := target.LastTerminationState.Terminated
	if term == nil {
		term = target.State.Terminated
	}
	if term != nil {
		ec := term.ExitCode
		diag.ExitCode = &ec
		diag.TermReason = term.Reason
		if term.Message != "" {
			diag.TermMessage = redact.Text(term.Message)
		}
	}

	type attempt struct {
		label string
		prev  bool
	}
	attempts := []attempt{{"current", false}}
	if target.RestartCount > 0 {
		attempts = []attempt{{"previous", true}, {"current", false}}
	}
	tailLines := int64(45)
	limitBytes := int64(8192)
	for _, a := range attempts {
		logCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		stream, err := c.client.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{
			Container:  target.Name,
			Previous:   a.prev,
			TailLines:  &tailLines,
			LimitBytes: &limitBytes,
		}).Stream(logCtx)
		if err != nil {
			cancel()
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(stream, 8192))
		_ = stream.Close()
		cancel()
		txt := strings.TrimSpace(string(raw))
		if txt != "" && !strings.HasPrefix(txt, "unable to retrieve container logs") {
			diag.LogSource = a.label
			diag.LogExcerpt = redact.Log(txt, 3500)
			break
		}
	}
	return diag
}

func (c *K8sCollector) isAuthorized(pod *corev1.Pod, rsMap map[string]*appsv1.ReplicaSet, depMap map[string]*appsv1.Deployment) bool {
	if pod.Labels["obserai.io/auto"] == "false" {
		return false
	}
	if pod.Labels["obserai.io/auto"] == "true" {
		return true
	}
	if !c.ceiling.AutoAuthorizeDeployments {
		return false
	}
	inAutoNS := false
	for _, ns := range c.ceiling.AutoNamespaces {
		if ns == pod.Namespace {
			inAutoNS = true
			break
		}
	}
	if !inAutoNS {
		return false
	}
	// Only stateless Deployment-owned Pods can be auto-authorized
	var rsOwner string
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.Kind == "ReplicaSet" {
			rsOwner = ref.Name
			break
		}
	}
	rs := rsMap[rsOwner]
	if rs == nil {
		return false
	}
	var depName string
	for _, ref := range rs.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.Kind == "Deployment" {
			depName = ref.Name
			break
		}
	}
	dep := depMap[depName]
	if dep == nil || dep.Spec.Paused || (dep.Spec.Replicas != nil && *dep.Spec.Replicas <= 0) {
		return false
	}
	return isStatelessPodSpec(pod.Spec)
}

func isStatelessPodSpec(spec corev1.PodSpec) bool {
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			if v.HostPath.Path == "/etc/localtime" || v.HostPath.Path == "/etc/timezone" {
				continue
			}
			return false
		}
		if v.PersistentVolumeClaim != nil || v.NFS != nil || v.CSI != nil {
			return false
		}
	}
	return true
}

func isSharedLocalSC(sc string) bool {
	switch strings.ToLower(strings.TrimSpace(sc)) {
	case "local-path", "local-storage", "hostpath":
		return true
	default:
		return false
	}
}

func eventTimestamp(ev *corev1.Event) string {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.UTC().Format(time.RFC3339)
	}
	if ev.Series != nil && !ev.Series.LastObservedTime.IsZero() {
		return ev.Series.LastObservedTime.UTC().Format(time.RFC3339)
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.UTC().Format(time.RFC3339)
	}
	if !ev.CreationTimestamp.IsZero() {
		return ev.CreationTimestamp.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("%s", time.Now().UTC().Format(time.RFC3339))
}
