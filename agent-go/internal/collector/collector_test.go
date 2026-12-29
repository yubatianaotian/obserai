package collector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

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
