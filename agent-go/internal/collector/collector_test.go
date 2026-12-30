package collector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"obserai-agent-go/internal/protocol"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInformerCollectorWithPrometheusAndGPUXid(t *testing.T) {
	// In-memory mock Prometheus transport (no TCP sockets needed)
	mockProm := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query().Get("query")
		if strings.Contains(q, `\`) {
			t.Fatalf("PromQL must not contain backslashes (breaks Prometheus v3): %s", q)
		}
		if strings.Contains(q, "node_filesystem_") && !strings.Contains(q, "/var/lib/kubelet/(pods|plugins)") {
			t.Fatalf("PromQL must exclude kubelet pod/plugin sub-mounts: %s", q)
		}
		var body string
		switch {
		case strings.Contains(q, "node_filesystem_avail_bytes") && !strings.Contains(q, "timestamp"):
			body = `{"status":"success","data":{"result":[
				{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/data","device":"/dev/sdb","fstype":"xfs"},"value":[1798450000,"15000000000"]},
				{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/","device":"/dev/sda1","fstype":"ext4"},"value":[1798450000,"80000000000"]}
			]}}`
		case strings.Contains(q, "node_filesystem_size_bytes"):
			body = `{"status":"success","data":{"result":[
				{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/data","device":"/dev/sdb","fstype":"xfs"},"value":[1798450000,"100000000000"]},
				{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/","device":"/dev/sda1","fstype":"ext4"},"value":[1798450000,"100000000000"]}
			]}}`
		case strings.Contains(q, "timestamp(node_filesystem_avail_bytes"):
			body = `{"status":"success","data":{"result":[
				{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/data"},"value":[1798450000,"5"]},
				{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/"},"value":[1798450000,"5"]}
			]}}`
		case strings.Contains(q, "node_filesystem_files_free"):
			body = `{"status":"success","data":{"result":[{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/data"},"value":[1798450000,"9000"]}]}}`
		case strings.Contains(q, "node_filesystem_files{"):
			body = `{"status":"success","data":{"result":[{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/data"},"value":[1798450000,"10000"]}]}}`
		case strings.Contains(q, "DCGM_FI_DEV_XID_ERRORS"):
			body = `{"status":"success","data":{"result":[{"metric":{"instance":"10.0.0.10:9400","gpu":"0","modelName":"Tesla T4"},"value":[1798450000,"79"]}]}}`
		default:
			body = `{"status":"success","data":{"result":[]}}`
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})

	// Fake K8s cluster with 1 GPU node + 1 crashing pod
	gpuNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-worker-01"},
		Status: corev1.NodeStatus{
			Addresses:   []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.10"}},
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{corev1.ResourceName("nvidia.com/gpu"): resource.MustParse("8")},
		},
	}
	badPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-crash-1", Namespace: "application", UID: "uid-1"},
		Spec: corev1.PodSpec{NodeName: gpuNode.Name, Volumes: []corev1.Volume{
			{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "db"}}},
			{Name: "also-data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "db"}}},
			{Name: "cache", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "api", Ready: false, RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
			},
		},
	}

	client := fake.NewSimpleClientset(gpuNode, badPod)
	ceiling := protocol.LocalCeiling{ObserveNamespaces: []string{"application"}}
	col := NewK8sCollector(client, "test-gpu-cluster", ceiling, "http://prometheus.mock:9090")
	col.prom.SetTransport(mockProm)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	col.Start(ctx)

	report, _ := col.Collect(ctx, 0, 1)
	if report.Capabilities.AgentRuntime != "go-informer" {
		t.Fatalf("unexpected runtime: %s", report.Capabilities.AgentRuntime)
	}
	if len(report.Nodes) != 1 || report.Nodes[0].GPUCount != 8 {
		t.Fatalf("expected 1 node with 8 GPUs, got: %+v", report.Nodes)
	}
	if len(report.NodeDisks) != 2 || report.NodeDisks[0].Node != "gpu-worker-01" || report.NodeDisks[0].Mountpoint != "/data" || report.NodeDisks[0].Percent != 85.0 {
		t.Fatalf("unexpected node disks: %+v", report.NodeDisks)
	}

	// Verify 3 incidents detected: Pod CrashLoopBackOff, NodeDisk /data 85%, and GPU Xid=79!
	var sawPod, sawDisk, sawGPU bool
	for _, inc := range report.Incidents {
		if inc.Kind == "Pod" && inc.Reason == "CrashLoopBackOff" {
			sawPod = true
			for _, refs := range []*protocol.PodResources{report.Pods[0].Resources, inc.Resources} {
				if refs == nil || refs.NodeName != gpuNode.Name || len(refs.PVCClaims) != 1 || refs.PVCClaims[0] != "db" {
					t.Fatalf("unexpected pod resources: %+v", refs)
				}
			}
		}
		if inc.Kind == "NodeDisk" && inc.Name == "gpu-worker-01:/data" {
			sawDisk = true
		}
		if inc.Kind == "Node" && strings.Contains(inc.Reason, "GPU Xid=79") {
			sawGPU = true
		}
	}
	if !sawPod || !sawDisk || !sawGPU {
		t.Fatalf("missing expected incidents (pod=%v disk=%v gpu=%v): %+v", sawPod, sawDisk, sawGPU, report.Incidents)
	}
}

func TestPVCIncompleteMetrics(t *testing.T) {
	prom := NewPromClient("http://prometheus.mock")
	prom.SetTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query().Get("query")
		rows := ""
		if strings.Contains(q, "capacity_bytes") {
			rows = `{"metric":{"namespace":"app","persistentvolumeclaim":"missing"},"value":[1,"100"]},
                    {"metric":{"namespace":"app","persistentvolumeclaim":"empty"},"value":[1,"100"]}`
		} else if !strings.Contains(q, "timestamp") {
			rows = `{"metric":{"namespace":"app","persistentvolumeclaim":"empty"},"value":[1,"0"]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"status":"success","data":{"result":[` + rows + `]}}`))}, nil
	}))
	result, err := prom.QueryPVCMetrics(context.Background(), []string{"app"})
	sample, ok := result[pvcKey{"app", "empty"}]
	if err != nil || len(result) != 1 || !ok || sample.used != 0 || sample.age < 120 {
		t.Fatalf("missing use must not become zero, unknown age must not be fresh: %+v %v", result, err)
	}
}

func TestPodStartupGraceSuppressesTransientProbeNotReady(t *testing.T) {
	now := time.Now()
	startedFalse := false

	// 1. Newly started Pod (15s ago) within readinessProbe budget (15 + 10*3 = 45s) -> suppressed
	freshPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "app-analysis-rpc-fresh",
			Namespace:         "application",
			UID:               "uid-fresh",
			CreationTimestamp: metav1.NewTime(now.Add(-18 * time.Second)),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "daprd"},
				{
					Name: "app-analysis-rpc",
					ReadinessProbe: &corev1.Probe{
						InitialDelaySeconds: 15,
						PeriodSeconds:       10,
						FailureThreshold:    3,
					},
				},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "daprd", Ready: false, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-15 * time.Second))}}},
				{Name: "app-analysis-rpc", Ready: false, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-14 * time.Second))}}},
			},
		},
	}

	// 2. Pod still running startupProbe (Started=false) -> suppressed
	startupProbePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "slow-java-app",
			Namespace:         "application",
			UID:               "uid-startup",
			CreationTimestamp: metav1.NewTime(now.Add(-90 * time.Second)),
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app", Ready: false, Started: &startedFalse, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-85 * time.Second))}}},
			},
		},
	}

	// 3. Pod stuck in ProbeNotReady well past grace window (120s ago) -> reported!
	stuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "app-analysis-rpc-stuck",
			Namespace:         "application",
			UID:               "uid-stuck",
			CreationTimestamp: metav1.NewTime(now.Add(-125 * time.Second)),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "daprd"},
				{
					Name: "app-analysis-rpc",
					ReadinessProbe: &corev1.Probe{
						InitialDelaySeconds: 10,
						PeriodSeconds:       10,
						FailureThreshold:    3,
					},
				},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "daprd", Ready: false, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-120 * time.Second))}}},
				{Name: "app-analysis-rpc", Ready: false, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-120 * time.Second))}}},
			},
		},
	}

	// 4. Newly created Pod that already crashed (CrashLoopBackOff) -> reported immediately!
	crashingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "app-analysis-rpc-crash",
			Namespace:         "application",
			UID:               "uid-crash",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Second)),
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app-analysis-rpc"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app-analysis-rpc", Ready: false, RestartCount: 1, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}},
			},
		},
	}

	client := fake.NewSimpleClientset(freshPod, startupProbePod, stuckPod, crashingPod)
	ceiling := protocol.LocalCeiling{ObserveNamespaces: []string{"application"}}
	col := NewK8sCollector(client, "prod-cluster", ceiling, "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	col.Start(ctx)

	report, _ := col.Collect(ctx, 0, 1)
	if len(report.Pods) != 4 {
		t.Fatalf("expected all 4 pods in PodSummary, got %d", len(report.Pods))
	}

	seenInc := map[string]protocol.Incident{}
	for _, inc := range report.Incidents {
		if inc.Kind == "Pod" {
			seenInc[inc.Name] = inc
		}
	}
	if _, ok := seenInc["app-analysis-rpc-fresh"]; ok {
		t.Fatalf("fresh starting pod must not trigger ProbeNotReady incident during startup grace")
	}
	if _, ok := seenInc["slow-java-app"]; ok {
		t.Fatalf("pod with Started=false (startupProbe active) must not trigger ProbeNotReady incident")
	}
	stuckInc, ok := seenInc["app-analysis-rpc-stuck"]
	if !ok || stuckInc.Reason != "ProbeNotReady" {
		t.Fatalf("expected stuck pod to trigger ProbeNotReady incident, got: %+v", seenInc)
	}
	if stuckInc.Diagnostics == nil || stuckInc.Diagnostics.Container != "app-analysis-rpc" {
		t.Fatalf("expected business container app-analysis-rpc selected over daprd sidecar, got: %+v", stuckInc.Diagnostics)
	}
	crashInc, ok := seenInc["app-analysis-rpc-crash"]
	if !ok || crashInc.Reason != "CrashLoopBackOff" {
		t.Fatalf("expected crashing pod to trigger immediately, got: %+v", seenInc)
	}
}

func TestSelectDiagnosticAndPrimaryContainerPrefersAppOverSidecar(t *testing.T) {
	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "daprd"},
				{Name: "app-analysis-rpc"},
			},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "daprd", Ready: false},
				{Name: "app-analysis-rpc", Ready: false},
			},
		},
	}
	if got := selectPrimaryContainer(pod); got != "app-analysis-rpc" {
		t.Fatalf("expected primary container app-analysis-rpc, got %q", got)
	}
	if got := selectDiagnosticContainer(pod); got == nil || got.Name != "app-analysis-rpc" {
		t.Fatalf("expected diagnostic container app-analysis-rpc over daprd, got %+v", got)
	}

	// When business container is Ready and only daprd sidecar fails, pick daprd.
	pod.Status.ContainerStatuses[1].Ready = true
	if got := selectDiagnosticContainer(pod); got == nil || got.Name != "daprd" {
		t.Fatalf("expected failing sidecar daprd when app is ready, got %+v", got)
	}
}
