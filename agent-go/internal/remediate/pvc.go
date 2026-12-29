package remediate

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"

	"obserai-agent-go/internal/protocol"
)

var qtyPattern = regexp.MustCompile(`^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|K|M|G|T)?$`)

// ParseQuantity matches ObserAI common.quantity byte parsing.
func ParseQuantity(value string) (int64, error) {
	m := qtyPattern.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return 0, fmt.Errorf("不支持的存储容量单位: %s", value)
	}
	num, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, fmt.Errorf("不支持的存储容量数值: %s", value)
	}
	var factor float64 = 1
	switch m[2] {
	case "Ki":
		factor = 1024
	case "Mi":
		factor = 1024 * 1024
	case "Gi":
		factor = 1024 * 1024 * 1024
	case "Ti":
		factor = 1024 * 1024 * 1024 * 1024
	case "K":
		factor = 1000
	case "M":
		factor = 1000 * 1000
	case "G":
		factor = 1000 * 1000 * 1000
	case "T":
		factor = 1000 * 1000 * 1000 * 1000
	}
	return int64(num * factor), nil
}

// CalcPVCTarget validates all safety preconditions and computes the next GiB target size.
// Matches hub/common.py pvc_target() 100%.
func CalcPVCTarget(pvc *corev1.PersistentVolumeClaim, sc *storagev1.StorageClass, policy protocol.Policy) (string, error) {
	if pvc == nil {
		return "", fmt.Errorf("PVC 不存在")
	}
	if pvc.Labels["obserai.io/auto"] != "true" {
		return "", fmt.Errorf("资源未显式授权 obserai.io/auto=true")
	}
	managedBy := pvc.Labels["app.kubernetes.io/managed-by"]
	if len(pvc.OwnerReferences) > 0 ||
		pvc.Annotations["argocd.argoproj.io/tracking-id"] != "" ||
		pvc.Labels["argocd.argoproj.io/instance"] != "" ||
		managedBy == "argocd" || managedBy == "Helm" {
		return "", fmt.Errorf("GitOps/Helm 管理的容量需要同步源配置，禁止直接覆盖")
	}
	if sc == nil || sc.AllowVolumeExpansion == nil || !*sc.AllowVolumeExpansion {
		return "", fmt.Errorf("StorageClass 不支持扩容")
	}
	if pvc.Status.Phase != corev1.ClaimBound {
		return "", fmt.Errorf("PVC 尚未 Bound")
	}
	for _, cond := range pvc.Status.Conditions {
		if cond.Status == corev1.ConditionTrue {
			return "", fmt.Errorf("PVC 存在进行中或异常条件")
		}
	}
	reqQ, ok := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
	if !ok {
		return "", fmt.Errorf("PVC 缺少存储请求容量")
	}
	current, err := ParseQuantity(reqQ.String())
	if err != nil {
		return "", err
	}
	var actual int64
	if capQ, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok {
		actual, _ = ParseQuantity(capQ.String())
	}
	if actual < current {
		return "", fmt.Errorf("上一次扩容尚未完成")
	}
	const gib = float64(1024 * 1024 * 1024)
	targetGiB := int(math.Ceil(float64(current) * float64(100+policy.PVCGrowthPercent) / 100.0 / gib))
	if targetGiB > policy.PVCMaxGiB {
		return "", fmt.Errorf("超过本环境容量上限")
	}
	return fmt.Sprintf("%dGi", targetGiB), nil
}
