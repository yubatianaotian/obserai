package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"obserai-agent-go/internal/protocol"
)

const (
	annDeploymentRevision = "deployment.kubernetes.io/revision"
	annChangeCause        = "kubernetes.io/change-cause"
	annArgoTrackingID     = "argocd.argoproj.io/tracking-id"
)

// argoAppList matches the subset of argoproj.io/v1alpha1 ApplicationList we need.
type argoAppList struct {
	Items []struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			Source struct {
				RepoURL string `json:"repoURL"`
				Path    string `json:"path"`
			} `json:"source"`
			Destination struct {
				Namespace string `json:"namespace"`
			} `json:"destination"`
		} `json:"spec"`
		Status struct {
			Sync struct {
				Status   string `json:"status"`
				Revision string `json:"revision"`
			} `json:"sync"`
			OperationState struct {
				FinishedAt string `json:"finishedAt"`
				Operation  struct {
					InitiatedBy struct {
						Username string `json:"username"`
					} `json:"initiatedBy"`
				} `json:"operation"`
			} `json:"operationState"`
			History []struct {
				ID          int64  `json:"id"`
				Revision    string `json:"revision"`
				DeployedAt  string `json:"deployedAt"`
				InitiatedBy struct {
					Username string `json:"username"`
				} `json:"initiatedBy"`
				Source struct {
					Path string `json:"path"`
				} `json:"source"`
			} `json:"history"`
		} `json:"status"`
	} `json:"items"`
}

// ParseArgoCDApplications extracts structured recent sync metadata from raw ArgoCD ApplicationList JSON.
func ParseArgoCDApplications(raw []byte, now time.Time) ([]protocol.ArgoCDSyncInfo, error) {
	var list argoAppList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	out := make([]protocol.ArgoCDSyncInfo, 0, len(list.Items))
	for _, item := range list.Items {
		info := protocol.ArgoCDSyncInfo{
			AppName:       item.Metadata.Name,
			AppNamespace:  item.Metadata.Namespace,
			DestNamespace: item.Spec.Destination.Namespace,
			Revision:      shortSHA(item.Status.Sync.Revision),
			SyncStatus:    item.Status.Sync.Status,
			SourcePath:    item.Spec.Source.Path,
			InitiatedBy:   item.Status.OperationState.Operation.InitiatedBy.Username,
		}
		deployedStr := item.Status.OperationState.FinishedAt
		if n := len(item.Status.History); n > 0 {
			latest := item.Status.History[n-1]
			if latest.DeployedAt != "" {
				deployedStr = latest.DeployedAt
			}
			if latest.Revision != "" {
				info.Revision = shortSHA(latest.Revision)
			}
			if latest.InitiatedBy.Username != "" {
				info.InitiatedBy = latest.InitiatedBy.Username
			}
			if latest.Source.Path != "" {
				info.SourcePath = latest.Source.Path
			}
			if n >= 2 {
				prev := item.Status.History[n-2]
				info.PrevRevision = shortSHA(prev.Revision)
				info.PrevHistoryID = prev.ID
			}
		}
		info.DeployedAt = deployedStr
		info.MinutesAgo = -1
		if t, err := time.Parse(time.RFC3339, deployedStr); err == nil {
			mins := int(now.Sub(t).Minutes())
			if mins < 0 {
				mins = 0
			}
			info.MinutesAgo = mins
		}
		out = append(out, info)
	}
	return out, nil
}

// queryArgoCDApps optionally fetches ArgoCD Application sync history.
// Gracefully degrades to empty list if ArgoCD CRD is absent or RBAC is not granted.
func (c *K8sCollector) queryArgoCDApps(ctx context.Context, now time.Time) []protocol.ArgoCDSyncInfo {
	if c.argoTestApps != nil {
		return c.argoTestApps
	}
	if !c.argoNextFetch.IsZero() && now.Before(c.argoNextFetch) {
		return c.argoCache
	}
	rc := c.client.Discovery().RESTClient()
	if rc == nil {
		c.argoNextFetch = now.Add(5 * time.Minute)
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := rc.Get().AbsPath("/apis/argoproj.io/v1alpha1/applications").DoRaw(reqCtx)
	if err != nil {
		// CRD missing (404) or RBAC restricted (403): back off quietly for 5 minutes.
		c.argoNextFetch = now.Add(5 * time.Minute)
		return c.argoCache
	}
	apps, err := ParseArgoCDApplications(raw, now)
	if err != nil {
		c.argoNextFetch = now.Add(60 * time.Second)
		return c.argoCache
	}
	c.argoCache = apps
	c.argoNextFetch = now.Add(30 * time.Second)
	return apps
}

// buildDeploymentChanges correlates Deployment/ReplicaSet revision diffs with optional ArgoCD syncs.
// Pure in-memory computation from Informer caches (zero extra APIServer calls).
func buildDeploymentChanges(
	ns string,
	depMap map[string]*appsv1.Deployment,
	rsMap map[string]*appsv1.ReplicaSet,
	argoApps []protocol.ArgoCDSyncInfo,
	now time.Time,
) map[string]*protocol.ChangeContext {
	// Group ReplicaSets by owning Deployment name
	byDeploy := make(map[string][]*appsv1.ReplicaSet)
	for _, rs := range rsMap {
		for _, ref := range rs.OwnerReferences {
			if ref.Controller != nil && *ref.Controller && ref.Kind == "Deployment" {
				byDeploy[ref.Name] = append(byDeploy[ref.Name], rs)
				break
			}
		}
	}

	argoByName := make(map[string]protocol.ArgoCDSyncInfo, len(argoApps))
	for _, a := range argoApps {
		argoByName[a.AppName] = a
	}

	changes := make(map[string]*protocol.ChangeContext, len(depMap))
	for depName, dep := range depMap {
		rsList := byDeploy[depName]
		if len(rsList) == 0 {
			continue
		}
		sort.Slice(rsList, func(i, j int) bool {
			ri := parseRevision(rsList[i].Annotations[annDeploymentRevision])
			rj := parseRevision(rsList[j].Annotations[annDeploymentRevision])
			if ri != rj {
				return ri > rj
			}
			return rsList[i].CreationTimestamp.Time.After(rsList[j].CreationTimestamp.Time)
		})

		currRS := rsList[0]
		var prevRS *appsv1.ReplicaSet
		if len(rsList) >= 2 {
			prevRS = rsList[1]
		}

		currRev := currRS.Annotations[annDeploymentRevision]
		prevRev := ""
		if prevRS != nil {
			prevRev = prevRS.Annotations[annDeploymentRevision]
		}

		deployedAt := currRS.CreationTimestamp.Time
		if deployedAt.IsZero() {
			deployedAt = dep.CreationTimestamp.Time
		}
		mins := int(now.Sub(deployedAt).Minutes())
		if mins < 0 {
			mins = 0
		}

		cause := strings.TrimSpace(currRS.Annotations[annChangeCause])
		if cause == "" {
			cause = strings.TrimSpace(dep.Annotations[annChangeCause])
		}

		var imgDiffs []protocol.ImageDiff
		var changedFields []string
		if prevRS != nil {
			imgDiffs, changedFields = diffPodSpecs(prevRS.Spec.Template.Spec, currRS.Spec.Template.Spec)
		}

		matchedArgo := matchArgoApp(ns, dep, argoByName, argoApps)
		rollbackCmd := fmt.Sprintf("kubectl -n %s rollout undo deployment/%s", ns, depName)
		if prevRev != "" {
			rollbackCmd = fmt.Sprintf("kubectl -n %s rollout undo deployment/%s --to-revision=%s", ns, depName, prevRev)
		}

		cc := &protocol.ChangeContext{
			Kind:          "Deployment",
			Namespace:     ns,
			Workload:      depName,
			Revision:      currRev,
			PrevRevision:  prevRev,
			DeployedAt:    deployedAt.UTC().Format(time.RFC3339),
			MinutesAgo:    mins,
			ChangeCause:   cause,
			ImageDiffs:    imgDiffs,
			ChangedFields: changedFields,
			ArgoCD:        matchedArgo,
			RollbackCmd:   rollbackCmd,
		}
		cc.Summary = formatChangeSummary(cc)
		changes[depName] = cc
	}
	return changes
}

func resolvePodDeployment(pod *corev1.Pod, rsMap map[string]*appsv1.ReplicaSet) string {
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.Kind == "ReplicaSet" {
			if rs := rsMap[ref.Name]; rs != nil {
				for _, dref := range rs.OwnerReferences {
					if dref.Controller != nil && *dref.Controller && dref.Kind == "Deployment" {
						return dref.Name
					}
				}
			}
		}
	}
	return ""
}

func isPodOnRevision(pod *corev1.Pod, rsMap map[string]*appsv1.ReplicaSet, targetRev string) bool {
	if targetRev == "" {
		return true
	}
	for _, ref := range pod.OwnerReferences {
		if ref.Controller != nil && *ref.Controller && ref.Kind == "ReplicaSet" {
			if rs := rsMap[ref.Name]; rs != nil {
				return rs.Annotations[annDeploymentRevision] == targetRev
			}
		}
	}
	return false
}

func diffPodSpecs(prev, curr corev1.PodSpec) ([]protocol.ImageDiff, []string) {
	prevByName := make(map[string]corev1.Container, len(prev.Containers))
	for _, c := range prev.Containers {
		prevByName[c.Name] = c
	}

	var diffs []protocol.ImageDiff
	fieldSet := make(map[string]bool)
	for _, c := range curr.Containers {
		old, ok := prevByName[c.Name]
		if !ok {
			fieldSet["containers"] = true
			diffs = append(diffs, protocol.ImageDiff{Container: c.Name, From: "<none>", To: c.Image})
			continue
		}
		if old.Image != c.Image {
			fieldSet["image"] = true
			diffs = append(diffs, protocol.ImageDiff{Container: c.Name, From: old.Image, To: c.Image})
		}
		if !reflect.DeepEqual(old.Env, c.Env) || !reflect.DeepEqual(old.EnvFrom, c.EnvFrom) {
			fieldSet["env"] = true
		}
		if !reflect.DeepEqual(old.Resources, c.Resources) {
			fieldSet["resources"] = true
		}
		if !reflect.DeepEqual(old.Command, c.Command) || !reflect.DeepEqual(old.Args, c.Args) {
			fieldSet["command"] = true
		}
	}
	fields := make([]string, 0, len(fieldSet))
	for k := range fieldSet {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	return diffs, fields
}

func matchArgoApp(ns string, dep *appsv1.Deployment, byName map[string]protocol.ArgoCDSyncInfo, all []protocol.ArgoCDSyncInfo) *protocol.ArgoCDSyncInfo {
	candidates := []string{
		dep.Labels["argocd.argoproj.io/instance"],
		dep.Labels["app.kubernetes.io/instance"],
	}
	if track := dep.Annotations[annArgoTrackingID]; track != "" {
		if idx := strings.Index(track, ":"); idx > 0 {
			candidates = append(candidates, track[:idx])
		}
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if app, ok := byName[cand]; ok {
			copyApp := app
			return &copyApp
		}
	}
	for _, app := range all {
		if app.DestNamespace == ns && app.AppName == dep.Name {
			copyApp := app
			return &copyApp
		}
	}
	return nil
}

func formatChangeSummary(cc *protocol.ChangeContext) string {
	ageDesc := formatMinutesAgo(cc.MinutesAgo)
	revDesc := ""
	if cc.PrevRevision != "" && cc.Revision != "" {
		revDesc = fmt.Sprintf(" (rev %s→%s)", cc.PrevRevision, cc.Revision)
	} else if cc.Revision != "" {
		revDesc = fmt.Sprintf(" (rev %s)", cc.Revision)
	}

	var parts []string
	parts = append(parts, fmt.Sprintf("%s部署 Deployment/%s%s", ageDesc, cc.Workload, revDesc))

	if len(cc.ImageDiffs) > 0 {
		var imgStrs []string
		for _, d := range cc.ImageDiffs {
			imgStrs = append(imgStrs, formatImageDiff(d))
		}
		parts = append(parts, "镜像变更: "+strings.Join(imgStrs, ", "))
	} else if len(cc.ChangedFields) > 0 {
		parts = append(parts, "配置变更: "+strings.Join(cc.ChangedFields, "/"))
	}
	if cc.ChangeCause != "" {
		parts = append(parts, "原因: "+cc.ChangeCause)
	}
	if cc.ArgoCD != nil {
		argoPart := fmt.Sprintf("ArgoCD 应用 %s 同步至 %s", cc.ArgoCD.AppName, cc.ArgoCD.Revision)
		if cc.ArgoCD.PrevRevision != "" {
			argoPart = fmt.Sprintf("ArgoCD 应用 %s (%s→%s)", cc.ArgoCD.AppName, cc.ArgoCD.PrevRevision, cc.ArgoCD.Revision)
		}
		if cc.ArgoCD.InitiatedBy != "" {
			argoPart += " 操作人:" + cc.ArgoCD.InitiatedBy
		}
		parts = append(parts, argoPart)
	}
	return strings.Join(parts, "；")
}

func formatImageDiff(d protocol.ImageDiff) string {
	fromRepo, fromTag := splitImageTag(d.From)
	toRepo, toTag := splitImageTag(d.To)
	if fromRepo != "" && fromRepo == toRepo && fromTag != "" && toTag != "" {
		return fmt.Sprintf("%s(%s: %s → %s)", d.Container, shortRepo(fromRepo), fromTag, toTag)
	}
	return fmt.Sprintf("%s(%s → %s)", d.Container, d.From, d.To)
}

func splitImageTag(img string) (string, string) {
	lastColon := strings.LastIndex(img, ":")
	lastSlash := strings.LastIndex(img, "/")
	if lastColon > lastSlash {
		return img[:lastColon], img[lastColon+1:]
	}
	return img, ""
}

func shortRepo(repo string) string {
	parts := strings.Split(repo, "/")
	return parts[len(parts)-1]
}

func formatMinutesAgo(mins int) string {
	if mins < 0 {
		return "未知时间"
	}
	if mins == 0 {
		return "刚刚(<1分钟前)"
	}
	if mins < 60 {
		return fmt.Sprintf("%d 分钟前", mins)
	}
	if mins < 1440 {
		return fmt.Sprintf("%d 小时前", mins/60)
	}
	return fmt.Sprintf("%d 天前", mins/1440)
}

func parseRevision(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v
}

func shortSHA(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
