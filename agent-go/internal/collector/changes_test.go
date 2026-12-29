package collector

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"obserai-agent-go/internal/protocol"
)

func TestChangeCorrelationDeploymentAndArgoCD(t *testing.T) {
	now := time.Now()
	isCtrl := true

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "checkout-api",
			Namespace: "application",
			Labels:    map[string]string{"argocd.argoproj.io/instance": "checkout-api"},
			Annotations: map[string]string{
				annDeploymentRevision: "2",
				annChangeCause:        "release v1.3: enable new payment router",
			},
		},
	}
	rsOld := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "checkout-api-rev1",
			Namespace:         "application",
			CreationTimestamp: metav1.NewTime(now.Add(-48 * time.Hour)),
			Annotations:       map[string]string{annDeploymentRevision: "1"},
			OwnerReferences:   []metav1.OwnerReference{{Kind: "Deployment", Name: "checkout-api", Controller: &isCtrl}},
		},
		Spec: appsv1.ReplicaSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "api", Image: "registry.internal/app/checkout:v1.2", Env: []corev1.EnvVar{{Name: "MODE", Value: "v1"}}},
					},
				},
			},
		},
	}
	rsNew := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "checkout-api-rev2",
			Namespace:         "application",
			CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Minute)),
			Annotations:       map[string]string{annDeploymentRevision: "2"},
			OwnerReferences:   []metav1.OwnerReference{{Kind: "Deployment", Name: "checkout-api", Controller: &isCtrl}},
		},
		Spec: appsv1.ReplicaSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "api", Image: "registry.internal/app/checkout:v1.3", Env: []corev1.EnvVar{{Name: "MODE", Value: "v2"}}},
					},
				},
			},
		},
	}
	crashPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "checkout-api-rev2-abc12",
			Namespace:       "application",
			UID:             "pod-uid-99",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "checkout-api-rev2", Controller: &isCtrl}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:         "api",
					Ready:        false,
					RestartCount: 4,
					State:        corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				},
			},
		},
	}

	argoRaw := []byte(`{
		"items": [{
			"metadata": {"name": "checkout-api", "namespace": "cd"},
			"spec": {
				"source": {"repoURL": "https://gitlab.example.com/sre/devops.git", "path": "application/checkout-api/prod"},
				"destination": {"namespace": "application"}
			},
			"status": {
				"sync": {"status": "Synced", "revision": "9a446501710295fca087fd34bfcb27857944140d"},
				"history": [
					{"id": 17, "revision": "e7bf80868ce8a01ce0be8ee1a1951c6624866554", "deployedAt": "2026-12-26T10:00:00Z", "initiatedBy": {"username": "ops@company.com"}},
					{"id": 18, "revision": "9a446501710295fca087fd34bfcb27857944140d", "deployedAt": "` + now.Add(-12*time.Minute).UTC().Format(time.RFC3339) + `", "initiatedBy": {"username": "alice@company.com"}}
				]
			}
		}]
	}`)
	argoApps, err := ParseArgoCDApplications(argoRaw, now)
	if err != nil {
		t.Fatalf("ParseArgoCDApplications failed: %v", err)
	}
	if len(argoApps) != 1 || argoApps[0].Revision != "9a446501" || argoApps[0].PrevRevision != "e7bf8086" || argoApps[0].InitiatedBy != "alice@company.com" || argoApps[0].PrevHistoryID != 17 {
		t.Fatalf("unexpected parsed argo app: %+v", argoApps)
	}

	client := fake.NewSimpleClientset(dep, rsOld, rsNew, crashPod)
	ceiling := protocol.LocalCeiling{ObserveNamespaces: []string{"application"}}
	col := NewK8sCollector(client, "prod-cluster", ceiling, "")
	col.argoTestApps = argoApps

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	col.Start(ctx)

	report, _ := col.Collect(ctx, 0, 1)
	if !report.Capabilities.ChangeCorrelation {
		t.Fatalf("expected change_correlation capability true")
	}

	var found *protocol.ChangeContext
	for _, inc := range report.Incidents {
		if inc.Kind == "Pod" && inc.Name == "checkout-api-rev2-abc12" && inc.Diagnostics != nil {
			found = inc.Diagnostics.RecentChange
		}
	}
	if found == nil {
		t.Fatalf("expected RecentChange attached to crashing pod incident, got: %+v", report.Incidents)
	}
	if found.Revision != "2" || found.PrevRevision != "1" {
		t.Fatalf("expected rev 1->2, got %s->%s", found.PrevRevision, found.Revision)
	}
	if found.MinutesAgo < 11 || found.MinutesAgo > 13 {
		t.Fatalf("expected ~12 minutes ago, got %d", found.MinutesAgo)
	}
	if len(found.ImageDiffs) != 1 || found.ImageDiffs[0].From != "registry.internal/app/checkout:v1.2" || found.ImageDiffs[0].To != "registry.internal/app/checkout:v1.3" {
		t.Fatalf("unexpected image diffs: %+v", found.ImageDiffs)
	}
	if found.ArgoCD == nil || found.ArgoCD.InitiatedBy != "alice@company.com" {
		t.Fatalf("expected matched ArgoCD sync info, got: %+v", found.ArgoCD)
	}
	if found.RollbackCmd != "kubectl -n application rollout undo deployment/checkout-api --to-revision=1" {
		t.Fatalf("unexpected rollback cmd: %s", found.RollbackCmd)
	}
	if !strings.Contains(found.Summary, "v1.2 → v1.3") || !strings.Contains(found.Summary, "alice@company.com") {
		t.Fatalf("summary missing key context: %s", found.Summary)
	}
}
