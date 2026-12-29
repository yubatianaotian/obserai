package remediate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"obserai-agent-go/internal/protocol"
	"obserai-agent-go/internal/redact"
)

// OwnerRef identifies the verified controlling Deployment of a Pod.
type OwnerRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// ActionRecord is persisted write-ahead to state.json so Agent restarts never double-execute.
type ActionRecord struct {
	ID            string         `json:"id"`
	Key           string         `json:"key"`
	Namespace     string         `json:"namespace"`
	Kind          string         `json:"kind"`
	Status        string         `json:"status"` // pending | recovered | failed | blocked
	TS            float64        `json:"ts"`
	VerifySeconds int            `json:"verify_seconds"`
	ResourceUID   string         `json:"resource_uid,omitempty"`
	Owner         *OwnerRef      `json:"owner,omitempty"`
	ExistingUIDs  []string       `json:"existing_uids,omitempty"`
	TargetSize    string         `json:"target_size,omitempty"`
	Threshold     int            `json:"threshold,omitempty"`
	Before        map[string]any `json:"before,omitempty"`
}

// Snapshot holds the in-memory Informer objects from the current collection cycle.
type Snapshot struct {
	Pods           []*corev1.Pod
	PodsByUID      map[string]*corev1.Pod
	PVCsByUID      map[string]*corev1.PersistentVolumeClaim
	Deployments    map[string]*appsv1.Deployment // key: ns/name
	ReplicaSets    map[string]*appsv1.ReplicaSet // key: ns/name
	StorageClasses map[string]*storagev1.StorageClass
}

// State is the durable controller state saved atomically to state.json.
type State struct {
	Revision  int                      `json:"revision"`
	LastCycle float64                  `json:"last_cycle"`
	Actions   map[string]*ActionRecord `json:"actions"`
	FirstSeen map[string]float64       `json:"first_seen"`
	Audit     []protocol.AuditEvent    `json:"audit"`
	Done      map[string]float64       `json:"done"`
}

func NewState() State {
	return State{
		Actions:   make(map[string]*ActionRecord),
		FirstSeen: make(map[string]float64),
		Audit:     []protocol.AuditEvent{},
		Done:      make(map[string]float64),
	}
}

func (s *State) EnsureMaps() {
	if s.Actions == nil {
		s.Actions = make(map[string]*ActionRecord)
	}
	if s.FirstSeen == nil {
		s.FirstSeen = make(map[string]float64)
	}
	if s.Audit == nil {
		s.Audit = []protocol.AuditEvent{}
	}
	if s.Done == nil {
		s.Done = make(map[string]float64)
	}
}

// Engine executes bounded, AI-gated, write-ahead-logged K8s remediations (evict-pod, expand-pvc).
type Engine struct {
	client    kubernetes.Interface
	envID     string
	ceiling   protocol.LocalCeiling
	state     *State
	saveState func() error
}

func NewEngine(client kubernetes.Interface, envID string, ceiling protocol.LocalCeiling, state *State, saveFn func() error) *Engine {
	state.EnsureMaps()
	if saveFn == nil {
		saveFn = func() error { return nil }
	}
	return &Engine{
		client:    client,
		envID:     envID,
		ceiling:   ceiling,
		state:     state,
		saveState: saveFn,
	}
}

func (e *Engine) PendingCount() int {
	n := 0
	for _, a := range e.state.Actions {
		if a.Status == "pending" {
			n++
		}
	}
	return n
}

func (e *Engine) emit(now float64, action, target, status, detail, resourceUID string, before, after any) {
	e.state.Audit = append(e.state.Audit, protocol.AuditEvent{
		ID:          newUUID(),
		TS:          now,
		Action:      action,
		Target:      target,
		Status:      status,
		Detail:      redact.Text(detail),
		ResourceUID: resourceUID,
		Before:      before,
		After:       after,
	})
	if len(e.state.Audit) > 1000 {
		e.state.Audit = e.state.Audit[len(e.state.Audit)-1000:]
	}
	_ = e.saveState()
}

// VerifyOwner confirms a Pod is controlled by a valid ReplicaSet -> Deployment chain.
func VerifyOwner(pod *corev1.Pod, snap *Snapshot) (*OwnerRef, *appsv1.Deployment, error) {
	if pod == nil {
		return nil, nil, errors.New("Pod 不存在")
	}
	var rsRef *metav1.OwnerReference
	for i := range pod.OwnerReferences {
		if pod.OwnerReferences[i].Controller != nil && *pod.OwnerReferences[i].Controller {
			rsRef = &pod.OwnerReferences[i]
			break
		}
	}
	if rsRef == nil || rsRef.Kind != "ReplicaSet" {
		return nil, nil, errors.New("只自动处理Deployment控制的Pod")
	}
	rs := snap.ReplicaSets[pod.Namespace+"/"+rsRef.Name]
	if rs == nil || string(rs.UID) != string(rsRef.UID) {
		return nil, nil, errors.New("ReplicaSet身份无法验证")
	}
	var depRef *metav1.OwnerReference
	for i := range rs.OwnerReferences {
		if rs.OwnerReferences[i].Controller != nil && *rs.OwnerReferences[i].Controller && rs.OwnerReferences[i].Kind == "Deployment" {
			depRef = &rs.OwnerReferences[i]
			break
		}
	}
	if depRef == nil {
		return nil, nil, errors.New("Deployment身份无法验证")
	}
	dep := snap.Deployments[pod.Namespace+"/"+depRef.Name]
	if dep == nil || string(dep.UID) != string(depRef.UID) {
		return nil, nil, errors.New("Deployment身份无法验证")
	}
	return &OwnerRef{Namespace: dep.Namespace, Name: dep.Name, UID: string(dep.UID)}, dep, nil
}

// VerifyActions checks pending actions against fresh observations (new healthy replica or expanded PVC).
func (e *Engine) VerifyActions(now float64, report *protocol.Report, snap *Snapshot) {
	changed := false
	for _, act := range e.state.Actions {
		if act.Status != "pending" {
			continue
		}
		ok := false
		var after any

		switch act.Kind {
		case "Pod":
			if act.Owner != nil {
				existing := make(map[string]bool, len(act.ExistingUIDs))
				for _, u := range act.ExistingUIDs {
					existing[u] = true
				}
				for _, pod := range snap.Pods {
					if pod.Namespace != act.Namespace || string(pod.UID) == act.ResourceUID || existing[string(pod.UID)] {
						continue
					}
					if !isPodReady(pod) {
						continue
					}
					owner, _, err := VerifyOwner(pod, snap)
					if err == nil && owner.UID == act.Owner.UID {
						ok = true
						after = map[string]any{
							"namespace": pod.Namespace,
							"name":      pod.Name,
							"uid":       string(pod.UID),
							"phase":     string(pod.Status.Phase),
							"ready":     true,
						}
						break
					}
				}
			}
		case "PVC":
			pvc := snap.PVCsByUID[act.ResourceUID]
			var vol *protocol.VolumeMetric
			for i := range report.Volumes {
				if report.Volumes[i].UID == act.ResourceUID && report.Volumes[i].Fresh {
					vol = &report.Volumes[i]
					break
				}
			}
			if pvc != nil && vol != nil {
				targetBytes, err1 := ParseQuantity(act.TargetSize)
				capBytes := int64(0)
				if capQ, exists := pvc.Status.Capacity[corev1.ResourceStorage]; exists {
					capBytes, _ = ParseQuantity(capQ.String())
				}
				hasCond := false
				for _, cond := range pvc.Status.Conditions {
					if cond.Status == corev1.ConditionTrue {
						hasCond = true
						break
					}
				}
				if err1 == nil && capBytes >= targetBytes && int64(vol.Capacity) >= targetBytes && vol.Percent < float64(act.Threshold) && !hasCond {
					ok = true
					after = map[string]any{
						"capacity":      pvc.Status.Capacity,
						"usage_percent": vol.Percent,
					}
				}
			}
		}

		if ok {
			act.Status = "recovered"
			e.emit(now, "verify", act.Key, "recovered", "已通过后续真实采集确认恢复", act.ResourceUID, act.Before, after)
			changed = true
		} else if now-act.TS > float64(act.VerifySeconds) {
			act.Status = "failed"
			e.emit(now, "verify", act.Key, "failed", "恢复超时；同一资源动作熔断24小时", act.ResourceUID, act.Before, nil)
			changed = true
		}
	}
	if changed {
		_ = e.saveState()
	}
}

func (e *Engine) eligible(now float64, inc protocol.Incident, policy protocol.Policy, report *protocol.Report) (string, error) {
	if !policy.Enabled {
		return "", errors.New("本环境自动处置已暂停")
	}
	if !contains(policy.Namespaces, inc.Namespace) {
		return "", errors.New("该命名空间仅监测，未授权自动处置")
	}
	for _, ce := range report.Errors {
		if ce.Source == inc.Namespace || ce.Source == inc.Namespace+"-controllers" {
			return "", errors.New("采集不完整，禁止执行")
		}
	}
	if inc.Kind == "Node" || inc.Kind == "NodeDisk" {
		return "", errors.New("节点及数据盘异常仅监测告警，不自动处置")
	}
	if !inc.OptIn {
		return "", errors.New("资源未显式授权 obserai.io/auto=true")
	}

	key := inc.Kind + "/" + inc.Namespace + "/" + inc.Name
	switch inc.Kind {
	case "Pod":
		if !policy.PodRestart {
			return "", errors.New("Pod自动恢复未启用")
		}
		if inc.Reason != "CrashLoopBackOff" && inc.Reason != "ProbeNotReady" {
			return "", errors.New("该原因不能通过安全重建自动解决")
		}
		first, exists := e.state.FirstSeen[inc.UID]
		if !exists {
			first = now
			e.state.FirstSeen[inc.UID] = first
		}
		if now-first < float64(policy.PodGraceSeconds) {
			return "", errors.New("异常仍在观察期")
		}
	case "PVC":
		if !policy.PVCExpand {
			return "", errors.New("本环境未启用PVC扩容")
		}
		if inc.Percent == nil || *inc.Percent < float64(policy.PVCThresholdPercent) {
			return "", errors.New("尚未达到扩容阈值")
		}
		if inc.Metric == nil || inc.Metric.Age >= 120 {
			return "", errors.New("容量指标已过期，禁止执行")
		}
	default:
		return "", errors.New("该资源类型不支持自动处置")
	}
	return key, nil
}

func (e *Engine) checkBudget(now float64, key string, policy protocol.Policy) error {
	var records []*ActionRecord
	for _, a := range e.state.Actions {
		if a.Status == "pending" && (a.Kind == "Pod" || a.Kind == "Memory") {
			if a.Key == key {
				return errors.New("上次动作仍在验证")
			}
			return errors.New("已有工作负载动作正在恢复验证，串行执行下一次修复")
		}
		if a.Key == key {
			records = append(records, a)
		}
	}
	var latestTS float64
	todayCount := 0
	for _, a := range records {
		if a.Status == "pending" {
			return errors.New("上次动作仍在验证")
		}
		if a.TS > latestTS {
			latestTS = a.TS
		}
		if now-a.TS < 86400 {
			todayCount++
			if a.Status == "failed" {
				return errors.New("恢复验证失败，已熔断24小时")
			}
		}
	}
	if len(records) > 0 && now-latestTS < float64(policy.CooldownSeconds) {
		return errors.New("动作处于冷却期")
	}
	if todayCount >= policy.MaxActionsPerDay {
		return errors.New("达到24小时动作上限")
	}
	return nil
}

func (e *Engine) buildProposalPayload(inc protocol.Incident, policy protocol.Policy, revision int, snap *Snapshot) (map[string]any, string, error) {
	ownerUID := ""
	targetSize := ""
	actionName := ""

	switch inc.Kind {
	case "Pod":
		pod := snap.PodsByUID[inc.UID]
		owner, _, err := VerifyOwner(pod, snap)
		if err != nil {
			return nil, "", err
		}
		ownerUID = owner.UID
		actionName = "evict-pod"
	case "PVC":
		pvc := snap.PVCsByUID[inc.UID]
		scName := ""
		if pvc != nil && pvc.Spec.StorageClassName != nil {
			scName = *pvc.Spec.StorageClassName
		}
		sz, err := CalcPVCTarget(pvc, snap.StorageClasses[scName], policy)
		if err != nil {
			return nil, "", err
		}
		targetSize = sz
		actionName = "expand-pvc"
	default:
		return nil, "", errors.New("不支持的动作类型")
	}

	uid := inc.UID
	if uid == "" {
		uid = inc.Kind + "/" + inc.Namespace + "/" + inc.Name
	}
	p := map[string]any{
		"environment": e.envID,
		"revision":    revision,
		"kind":        inc.Kind,
		"namespace":   inc.Namespace,
		"name":        inc.Name,
		"uid":         uid,
		"owner_uid":   ownerUID,
		"reason":      inc.Reason,
		"action":      actionName,
		"target_size": targetSize,
	}
	raw, err := protocol.CanonicalJSON(p)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return p, hex.EncodeToString(sum[:]), nil
}

// BuildProposals builds up to 3 signed-identity candidate proposals for Hub's AI decision gate.
func (e *Engine) BuildProposals(now float64, policy *protocol.Policy, policyUntil float64, revision int, report *protocol.Report, snap *Snapshot) []any {
	if policy == nil || now >= policyUntil {
		return []any{}
	}
	out := make([]any, 0, 3)
	for _, inc := range report.Incidents {
		if _, err := e.eligible(now, inc, *policy, report); err != nil {
			continue
		}
		p, pid, err := e.buildProposalPayload(inc, *policy, revision, snap)
		if err != nil {
			continue
		}
		budgetKey := inc.Kind + "/" + inc.Namespace + "/" + inc.Name
		if inc.Kind == "Pod" {
			budgetKey = fmt.Sprintf("Pod/%s/%s", inc.Namespace, p["owner_uid"])
		}
		if err := e.checkBudget(now, budgetKey, *policy); err != nil {
			continue
		}

		var relEvents []protocol.WarningEvent
		for _, ev := range report.WarningEvents {
			if ev.Namespace == inc.Namespace && ev.Object == inc.Name {
				relEvents = append(relEvents, ev)
				if len(relEvents) >= 8 {
					break
				}
			}
		}
		evidence := map[string]any{
			"incident":              inc,
			"errors":                report.Errors,
			"recent_warning_events": relEvents,
			"rule_checks":           "本地范围、连续异常观察期、控制器身份、工作负载授权和次数预算已通过",
		}
		if inc.Kind == "Pod" {
			pod := snap.PodsByUID[inc.UID]
			if owner, dep, err := VerifyOwner(pod, snap); err == nil {
				replicas := int32(1)
				if dep.Spec.Replicas != nil {
					replicas = *dep.Spec.Replicas
				}
				evidence["owner"] = map[string]any{"kind": "Deployment", "uid": owner.UID, "replicas": replicas}
				evidence["persistent_business_storage"] = !isStatelessSpec(pod.Spec)
				evidence["observed_abnormal_seconds"] = int(now - e.state.FirstSeen[inc.UID])
			}
		} else if inc.Kind == "PVC" {
			for _, item := range report.PVCInventory {
				if item.UID == inc.UID {
					evidence["storage"] = item
					break
				}
			}
		}
		out = append(out, map[string]any{
			"id":       pid,
			"proposal": p,
			"evidence": evidence,
		})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func assertAIDecision(now float64, policyUntil float64, aiRequired bool, decisions map[string]protocol.AIDecision, proposalID string) (protocol.AIDecision, error) {
	if !aiRequired || now >= policyUntil {
		return protocol.AIDecision{}, errors.New("AI决策通道尚未就绪或策略已过期，禁止执行")
	}
	dec, ok := decisions[proposalID]
	if !ok || dec.Status != "approved" {
		status := dec.Status
		if status == "" {
			status = "等待模型评估"
		}
		reason := dec.Reason
		if reason == "" {
			reason = "尚未取得批准"
		}
		return protocol.AIDecision{}, fmt.Errorf("AI决策：%s；%s", status, reason)
	}
	if dec.ID != proposalID || dec.Expires <= now+5 || dec.Confidence < 0.85 || dec.Confidence > 1.0 {
		return protocol.AIDecision{}, errors.New("AI批准已过期、置信度不足或身份不匹配，禁止执行")
	}
	return dec, nil
}

// Remediate evaluates every incident's automatic disposition and executes at most one AI-approved action.
// Returns true if an execution attempt was performed (so the runner can push fresh audit events immediately).
func (e *Engine) Remediate(
	ctx context.Context,
	now float64,
	policy *protocol.Policy,
	policyUntil float64,
	revision int,
	aiRequired bool,
	decisions map[string]protocol.AIDecision,
	report *protocol.Report,
	snap *Snapshot,
) bool {
	if policy == nil || now >= policyUntil {
		return false
	}
	attempted := false
	for i := range report.Incidents {
		inc := &report.Incidents[i]
		inc.Automatic = false

		if _, err := e.eligible(now, *inc, *policy, report); err != nil {
			inc.Disposition = err.Error()
			continue
		}
		// Pre-check resource capability before marking automatic=true
		if inc.Kind == "PVC" {
			pvc := snap.PVCsByUID[inc.UID]
			scName := ""
			if pvc != nil && pvc.Spec.StorageClassName != nil {
				scName = *pvc.Spec.StorageClassName
			}
			if _, err := CalcPVCTarget(pvc, snap.StorageClasses[scName], *policy); err != nil {
				inc.Disposition = err.Error()
				continue
			}
		} else if inc.Kind == "Pod" {
			if _, _, err := VerifyOwner(snap.PodsByUID[inc.UID], snap); err != nil {
				inc.Disposition = err.Error()
				continue
			}
		}

		inc.Automatic = true
		inc.Disposition = "符合自动处置策略"

		if policy.Enabled && !attempted {
			if err := e.executeOne(ctx, now, *inc, *policy, policyUntil, revision, aiRequired, decisions, snap); err != nil {
				inc.Disposition = err.Error()
			} else {
				attempted = true
			}
		}
	}
	_ = e.saveState()
	return attempted
}

func (e *Engine) executeOne(
	ctx context.Context,
	now float64,
	inc protocol.Incident,
	policy protocol.Policy,
	policyUntil float64,
	revision int,
	aiRequired bool,
	decisions map[string]protocol.AIDecision,
	snap *Snapshot,
) error {
	_, proposalID, err := e.buildProposalPayload(inc, policy, revision, snap)
	if err != nil {
		return err
	}

	var (
		key        = inc.Kind + "/" + inc.Namespace + "/" + inc.Name
		pod        *corev1.Pod
		owner      *OwnerRef
		pvc        *corev1.PersistentVolumeClaim
		targetSize string
	)

	if inc.Kind == "Pod" {
		pod = snap.PodsByUID[inc.UID]
		owner, _, err = VerifyOwner(pod, snap)
		if err != nil {
			return err
		}
		key = "Pod/" + owner.Namespace + "/" + owner.UID
		// Live re-check against APIServer right before eviction (prevents stale cache races)
		fresh, err := e.client.CoreV1().Pods(inc.Namespace).Get(ctx, inc.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("实时校验Pod失败：%s", redact.Text(err.Error()))
		}
		if string(fresh.UID) != inc.UID || fresh.DeletionTimestamp != nil || isPodReady(fresh) {
			return errors.New("Pod已恢复、身份变化或授权失效，取消重建")
		}
	} else if inc.Kind == "PVC" {
		pvc = snap.PVCsByUID[inc.UID]
		scName := ""
		if pvc != nil && pvc.Spec.StorageClassName != nil {
			scName = *pvc.Spec.StorageClassName
		}
		targetSize, err = CalcPVCTarget(pvc, snap.StorageClasses[scName], policy)
		if err != nil {
			return err
		}
	}

	if err := e.checkBudget(now, key, policy); err != nil {
		return err
	}
	decision, err := assertAIDecision(now, policyUntil, aiRequired, decisions, proposalID)
	if err != nil {
		return err
	}

	aid := newUUID()
	before := map[string]any{
		"name":    inc.Name,
		"reason":  inc.Reason,
		"percent": inc.Percent,
		"ready":   inc.Ready,
	}
	act := &ActionRecord{
		ID:            aid,
		Key:           key,
		Namespace:     inc.Namespace,
		Kind:          inc.Kind,
		Status:        "pending",
		TS:            now,
		VerifySeconds: policy.VerificationSeconds,
		ResourceUID:   inc.UID,
		Before:        before,
	}
	if pod != nil {
		act.Owner = owner
		for _, p := range snap.Pods {
			if p.Namespace == inc.Namespace {
				act.ExistingUIDs = append(act.ExistingUIDs, string(p.UID))
			}
		}
	}
	if pvc != nil {
		act.TargetSize = targetSize
		act.Threshold = policy.PVCThresholdPercent
		if reqQ, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; ok {
			before["requested"] = reqQ.String()
		}
	}

	// Write-ahead reservation BEFORE mutating K8s state so crashes never double-execute.
	e.state.Actions[aid] = act
	_ = e.saveState()
	e.emit(now, "prepare", key, "prepared", "策略、本地授权、预算、资源身份校验通过", inc.UID, before, nil)

	var (
		execErr error
		label   string
	)
	if pod != nil {
		uid := types.UID(inc.UID)
		eviction := &policyv1.Eviction{
			ObjectMeta: metav1.ObjectMeta{Name: inc.Name, Namespace: inc.Namespace},
			DeleteOptions: &metav1.DeleteOptions{
				Preconditions: &metav1.Preconditions{UID: &uid},
			},
		}
		execErr = e.client.CoreV1().Pods(inc.Namespace).EvictV1(ctx, eviction)
		label = "evict-pod"
	} else if pvc != nil {
		reqQ := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
		reqStr := reqQ.String()
		patchOps := []map[string]any{
			{"op": "test", "path": "/metadata/uid", "value": string(pvc.UID)},
			{"op": "test", "path": "/metadata/resourceVersion", "value": pvc.ResourceVersion},
			{"op": "test", "path": "/spec/resources/requests/storage", "value": reqStr},
			{"op": "replace", "path": "/spec/resources/requests/storage", "value": targetSize},
		}
		patchBytes, _ := json.Marshal(patchOps)
		_, execErr = e.client.CoreV1().PersistentVolumeClaims(pvc.Namespace).Patch(
			ctx, pvc.Name, types.JSONPatchType, patchBytes, metav1.PatchOptions{},
		)
		label = "expand-pvc"
	}

	if execErr != nil {
		act.Status = "blocked"
		e.emit(now, "execute", key, "blocked", "API拒绝或执行失败："+redact.Text(execErr.Error()), inc.UID, before, nil)
	} else {
		detail := fmt.Sprintf("AI批准（%s）：%s；动作已提交，等待后续观测验证恢复", decision.Model, decision.Reason)
		e.emit(now, label, key, "executed", detail, inc.UID, before, map[string]any{
			"target_size":    act.TargetSize,
			"ai_decision_id": decision.ID,
			"ai_model":       decision.Model,
			"confidence":     decision.Confidence,
		})
	}
	_ = e.saveState()
	return nil
}

// PruneState cleans up expired first_seen entries and completed historical actions.
func (e *Engine) PruneState(now float64, report *protocol.Report) {
	activePodUIDs := make(map[string]bool)
	for _, inc := range report.Incidents {
		if inc.Kind == "Pod" && (inc.Reason == "CrashLoopBackOff" || inc.Reason == "ProbeNotReady") && inc.UID != "" {
			activePodUIDs[inc.UID] = true
		}
	}
	for uid := range e.state.FirstSeen {
		if !activePodUIDs[uid] {
			delete(e.state.FirstSeen, uid)
		}
	}
	for id, act := range e.state.Actions {
		if act.Status == "pending" {
			continue
		}
		ttl := 172800.0
		if act.Kind == "Memory" {
			ttl = 7 * 86400.0
		}
		if now-act.TS >= ttl {
			delete(e.state.Actions, id)
		}
	}
	for cid, ts := range e.state.Done {
		if now-ts >= 86400 {
			delete(e.state.Done, cid)
		}
	}
}

func isPodReady(pod *corev1.Pod) bool {
	if pod.DeletionTimestamp != nil || len(pod.Status.ContainerStatuses) == 0 {
		return false
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if !cs.Ready {
			return false
		}
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func isStatelessSpec(spec corev1.PodSpec) bool {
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

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
