package remediate

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"obserai-agent-go/internal/protocol"
)

func TestCalcPVCTargetSafetyPreconditions(t *testing.T) {
	allow := true
	sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "ebs-gp3"}, AllowVolumeExpansion: &allow}
	pol := protocol.Policy{PVCGrowthPercent: 20, PVCMaxGiB: 50}

	makePVC := func() *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "data-0",
				Namespace:       "application",
				UID:             "pvc-uid-1",
				ResourceVersion: "42",
				Labels:          map[string]string{"obserai.io/auto": "true"},
			},
			Spec: corev1.PersistentVolumeClaimSpec{
				Resources: corev1.VolumeResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
				},
			},
			Status: corev1.PersistentVolumeClaimStatus{
				Phase:    corev1.ClaimBound,
				Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
			},
		}
	}

	// 1. Valid PVC grows 10Gi -> 12Gi
	pvc := makePVC()
	got, err := CalcPVCTarget(pvc, sc, pol)
	if err != nil || got != "12Gi" {
		t.Fatalf("expected 12Gi, got %q err=%v", got, err)
	}

	// 2. ArgoCD-managed PVC is rejected
	argoPVC := makePVC()
	argoPVC.Labels["argocd.argoproj.io/instance"] = "my-app"
	if _, err := CalcPVCTarget(argoPVC, sc, pol); err == nil || !strings.Contains(err.Error(), "GitOps/Helm") {
		t.Fatalf("expected GitOps rejection, got err=%v", err)
	}

	// 3. Exceeds PVCMaxGiB rejected
	bigPol := protocol.Policy{PVCGrowthPercent: 20, PVCMaxGiB: 11}
	if _, err := CalcPVCTarget(pvc, sc, bigPol); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("expected max cap rejection, got err=%v", err)
	}
}

func TestPodEvictionAIGateAndRecoveryVerification(t *testing.T) {
	isCtrl := true
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "application", UID: "dep-uid-1"},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-rs1",
			Namespace:       "application",
			UID:             "rs-uid-1",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api", UID: "dep-uid-1", Controller: &isCtrl}},
		},
	}
	badPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-rs1-bad",
			Namespace:       "application",
			UID:             "pod-uid-bad",
			Labels:          map[string]string{"obserai.io/auto": "true"},
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", UID: "rs-uid-1", Controller: &isCtrl}},
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: false}},
		},
	}
	existingHealthy := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-rs1-oldok",
			Namespace:       "application",
			UID:             "pod-uid-oldok",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", UID: "rs-uid-1", Controller: &isCtrl}},
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true}},
		},
	}

	client := fake.NewSimpleClientset(badPod, existingHealthy)
	evicted := false
	client.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() == "eviction" {
			evicted = true
			return true, nil, nil
		}
		return false, nil, nil
	})

	state := NewState()
	ceiling := protocol.LocalCeiling{ObserveNamespaces: []string{"application"}, AutoNamespaces: []string{"application"}, PodRestart: true}
	eng := NewEngine(client, "prod-cluster", ceiling, &state, nil)
	pol := protocol.Policy{
		Enabled:             true,
		Namespaces:          []string{"application"},
		PodRestart:          true,
		PodGraceSeconds:     120,
		CooldownSeconds:     600,
		MaxActionsPerDay:    2,
		VerificationSeconds: 300,
	}

	snap := &Snapshot{
		Pods:        []*corev1.Pod{badPod, existingHealthy},
		PodsByUID:   map[string]*corev1.Pod{"pod-uid-bad": badPod, "pod-uid-oldok": existingHealthy},
		Deployments: map[string]*appsv1.Deployment{"application/api": dep},
		ReplicaSets: map[string]*appsv1.ReplicaSet{"application/api-rs1": rs},
	}
	readyFalse := false
	report := &protocol.Report{
		Incidents: []protocol.Incident{{
			Kind: "Pod", Namespace: "application", Name: "api-rs1-bad", UID: "pod-uid-bad",
			Ready: &readyFalse, OptIn: true, Reason: "CrashLoopBackOff",
		}},
	}

	t0 := 1700000000.0
	// Step 1: Within grace period -> no proposals yet
	if props := eng.BuildProposals(t0, &pol, t0+90, 1, report, snap); len(props) != 0 {
		t.Fatalf("expected 0 proposals during grace period, got %d", len(props))
	}

	// Step 2: Past grace period -> proposal built
	t1 := t0 + 130
	props := eng.BuildProposals(t1, &pol, t1+90, 1, report, snap)
	if len(props) != 1 {
		t.Fatalf("expected 1 proposal after grace period, got %d", len(props))
	}
	propID := props[0].(map[string]any)["id"].(string)

	// Step 3: Low confidence AI decision -> MUST NOT evict
	lowDec := map[string]protocol.AIDecision{
		propID: {ID: propID, Status: "approved", Confidence: 0.60, Expires: t1 + 60, Model: "glm"},
	}
	eng.Remediate(context.Background(), t1, &pol, t1+90, 1, true, lowDec, report, snap)
	if evicted {
		t.Fatalf("must not evict when AI confidence < 0.85")
	}

	// Step 4: Approved AI decision (0.95) -> MUST evict + record pending action
	okDec := map[string]protocol.AIDecision{
		propID: {ID: propID, Status: "approved", Confidence: 0.95, Expires: t1 + 60, Model: "glm", Reason: "stateless crash"},
	}
	acted := eng.Remediate(context.Background(), t1, &pol, t1+90, 1, true, okDec, report, snap)
	if !acted || !evicted || eng.PendingCount() != 1 {
		t.Fatalf("expected eviction executed and 1 pending action (acted=%v evicted=%v pending=%d)", acted, evicted, eng.PendingCount())
	}

	// Step 5: Existing healthy replica alone does NOT mark recovered
	eng.VerifyActions(t1+30, report, snap)
	if eng.PendingCount() != 1 {
		t.Fatalf("existing healthy pod must not count as recovery")
	}

	// Step 6: Brand-new healthy replica owned by same Deployment marks recovered!
	newPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "api-rs1-newok",
			Namespace:       "application",
			UID:             types.UID("pod-uid-newok"),
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs1", UID: "rs-uid-1", Controller: &isCtrl}},
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			ContainerStatuses: []corev1.ContainerStatus{{Name: "api", Ready: true}},
		},
	}
	snap.Pods = append(snap.Pods, newPod)
	snap.PodsByUID["pod-uid-newok"] = newPod
	eng.VerifyActions(t1+60, report, snap)
	if eng.PendingCount() != 0 {
		t.Fatalf("expected action marked recovered after new healthy replica appeared")
	}
}

func TestPVCExpandJSONPatchAndCircuitBreaker(t *testing.T) {
	allow := true
	sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "ebs-gp3"}, AllowVolumeExpansion: &allow}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "app-data",
			Namespace:       "application",
			UID:             "pvc-uid-7",
			ResourceVersion: "11",
			Labels:          map[string]string{"obserai.io/auto": "true"},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: &sc.Name,
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
			},
		},
		Status: corev1.PersistentVolumeClaimStatus{
			Phase:    corev1.ClaimBound,
			Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
		},
	}

	client := fake.NewSimpleClientset(pvc)
	var patchedBody string
	client.PrependReactor("patch", "persistentvolumeclaims", func(action k8stesting.Action) (bool, runtime.Object, error) {
		pa := action.(k8stesting.PatchAction)
		patchedBody = string(pa.GetPatch())
		return true, pvc, nil
	})

	state := NewState()
	eng := NewEngine(client, "prod-cluster", protocol.LocalCeiling{ObserveNamespaces: []string{"application"}, AutoNamespaces: []string{"application"}, PVCExpand: true, PVCMaxGiB: 100}, &state, nil)
	pol := protocol.Policy{
		Enabled:             true,
		Namespaces:          []string{"application"},
		PVCExpand:           true,
		PVCThresholdPercent: 85,
		PVCGrowthPercent:    20,
		PVCMaxGiB:           100,
		CooldownSeconds:     300,
		MaxActionsPerDay:    2,
		VerificationSeconds: 120,
	}
	pct := 92.0
	report := &protocol.Report{
		Incidents: []protocol.Incident{{
			Kind: "PVC", Namespace: "application", Name: "app-data", UID: "pvc-uid-7",
			OptIn: true, Reason: "PVC容量接近上限", Percent: &pct,
			Metric: &protocol.MetricSummary{Used: 92, Capacity: 100, Age: 10},
		}},
		PVCInventory: []protocol.PVCItem{{Namespace: "application", Name: "app-data", UID: "pvc-uid-7"}},
	}
	snap := &Snapshot{
		PVCsByUID:      map[string]*corev1.PersistentVolumeClaim{"pvc-uid-7": pvc},
		StorageClasses: map[string]*storagev1.StorageClass{"ebs-gp3": sc},
	}

	t0 := 1700000000.0
	props := eng.BuildProposals(t0, &pol, t0+90, 2, report, snap)
	if len(props) != 1 {
		t.Fatalf("expected 1 PVC proposal, got %d", len(props))
	}
	propID := props[0].(map[string]any)["id"].(string)
	okDec := map[string]protocol.AIDecision{
		propID: {ID: propID, Status: "approved", Confidence: 0.92, Expires: t0 + 60, Model: "glm", Reason: "volume near full"},
	}

	acted := eng.Remediate(context.Background(), t0, &pol, t0+90, 2, true, okDec, report, snap)
	if !acted || !strings.Contains(patchedBody, `"value":"12Gi"`) || !strings.Contains(patchedBody, `"op":"test"`) {
		t.Fatalf("expected atomic JSON patch to 12Gi, got acted=%v patch=%s", acted, patchedBody)
	}

	// Timeout verification -> fails and trips 24h circuit breaker
	eng.VerifyActions(t0+200, report, snap)
	if eng.PendingCount() != 0 {
		t.Fatalf("expected pending action failed on timeout")
	}
	if props2 := eng.BuildProposals(t0+700, &pol, t0+790, 2, report, snap); len(props2) != 0 {
		t.Fatalf("expected 24h circuit breaker to block further proposals, got %d", len(props2))
	}
}
