package protocol

// Version must match ObserAI hub.py common.VERSION for drop-in compatibility.
const Version = "0.2.0"

// LocalCeiling mirrors /code/local-policy.json mounted into the Agent container.
type LocalCeiling struct {
	ObserveNamespaces        []string          `json:"observe_namespaces"`
	AutoNamespaces           []string          `json:"auto_namespaces"`
	UIDOnlyNamespaces        []string          `json:"uid_only_namespaces,omitempty"`
	PodRestart               bool              `json:"pod_restart"`
	PVCExpand                bool              `json:"pvc_expand"`
	PVCMaxGiB                int               `json:"pvc_max_gib"`
	MaxActionsPerDay         int               `json:"max_actions_per_day"`
	CooldownSeconds          int               `json:"cooldown_seconds"`
	Demo                     bool              `json:"demo"`
	AutoAuthorizeDeployments bool              `json:"auto_authorize_deployments"`
	DeploymentAllowlist      []DeploymentGrant `json:"deployment_allowlist,omitempty"`
	MemoryResize             bool              `json:"memory_resize,omitempty"`
}

type DeploymentGrant struct {
	Namespace string `json:"namespace"`
	UID       string `json:"uid"`
}

// Policy is the remote policy returned inside Hub's signed envelope.
type Policy struct {
	Enabled             bool     `json:"enabled"`
	Namespaces          []string `json:"namespaces"`
	PodRestart          bool     `json:"pod_restart"`
	PodGraceSeconds     int      `json:"pod_grace_seconds"`
	MemoryResize        bool     `json:"memory_resize"`
	PVCExpand           bool     `json:"pvc_expand"`
	PVCThresholdPercent int      `json:"pvc_threshold_percent"`
	PVCGrowthPercent    int      `json:"pvc_growth_percent"`
	PVCMaxGiB           int      `json:"pvc_max_gib"`
	CooldownSeconds     int      `json:"cooldown_seconds"`
	MaxActionsPerDay    int      `json:"max_actions_per_day"`
	VerificationSeconds int      `json:"verification_seconds"`
	DemoCleanup         bool     `json:"demo_cleanup"`
}

// PodResources records declared claims, not proof of a successful mount.
type PodResources struct {
	NodeName  string   `json:"node_name"`
	PVCClaims []string `json:"pvc_claims,omitempty"`
}

type PodSummary struct {
	Resources *PodResources `json:"resources,omitempty"`
	Namespace string        `json:"namespace"`
	Name      string        `json:"name"`
	UID       string        `json:"uid"`
	Phase     string        `json:"phase"`
	Ready     bool          `json:"ready"`
	Restarts  int32         `json:"restarts"`
	OptIn     bool          `json:"opt_in"`
}

type ImageDiff struct {
	Container string `json:"container"`
	From      string `json:"from"`
	To        string `json:"to"`
}

type ArgoCDSyncInfo struct {
	AppName       string `json:"app_name"`
	AppNamespace  string `json:"app_namespace,omitempty"`
	DestNamespace string `json:"dest_namespace,omitempty"`
	Revision      string `json:"revision"`
	PrevRevision  string `json:"prev_revision,omitempty"`
	SyncStatus    string `json:"sync_status,omitempty"`
	DeployedAt    string `json:"deployed_at,omitempty"`
	MinutesAgo    int    `json:"minutes_ago"`
	InitiatedBy   string `json:"initiated_by,omitempty"`
	SourcePath    string `json:"source_path,omitempty"`
	PrevHistoryID int64  `json:"prev_history_id,omitempty"`
}

type ChangeContext struct {
	Kind          string          `json:"kind"`
	Namespace     string          `json:"namespace"`
	Workload      string          `json:"workload"`
	Revision      string          `json:"revision,omitempty"`
	PrevRevision  string          `json:"prev_revision,omitempty"`
	DeployedAt    string          `json:"deployed_at,omitempty"`
	MinutesAgo    int             `json:"minutes_ago"`
	ChangeCause   string          `json:"change_cause,omitempty"`
	ImageDiffs    []ImageDiff     `json:"image_diffs,omitempty"`
	ChangedFields []string        `json:"changed_fields,omitempty"`
	ArgoCD        *ArgoCDSyncInfo `json:"argocd,omitempty"`
	Summary       string          `json:"summary"`
	RollbackCmd   string          `json:"rollback_cmd,omitempty"`
}

type LogErrorSpike struct {
	WindowSeconds int      `json:"window_seconds"`
	ErrorCount    int      `json:"error_count"`
	BaselineCount int      `json:"baseline_count"`
	Ratio         float64  `json:"ratio"`
	TopSignatures []string `json:"top_signatures,omitempty"`
	Summary       string   `json:"summary"`
}

type PodDiagnostics struct {
	Container    string         `json:"container"`
	ExitCode     *int32         `json:"exit_code,omitempty"`
	TermReason   string         `json:"term_reason"`
	TermMessage  string         `json:"term_message"`
	LogSource    string         `json:"log_source"`
	LogExcerpt   string         `json:"log_excerpt"`
	RecentChange *ChangeContext `json:"recent_change,omitempty"`
	ErrorSpike   *LogErrorSpike `json:"error_spike,omitempty"`
}

type PVCItem struct {
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	UID          string `json:"uid"`
	Requested    string `json:"requested"`
	Capacity     string `json:"capacity,omitempty"`
	Phase        string `json:"phase,omitempty"`
	StorageClass string `json:"storageClass,omitempty"`
	Expandable   bool   `json:"expandable"`
	OptIn        bool   `json:"opt_in"`
}

type VolumeMetric struct {
	PVCItem
	Used     float64 `json:"used"`
	Capacity float64 `json:"capacity"`
	Age      float64 `json:"age"`
	Percent  float64 `json:"percent"`
	Basis    string  `json:"basis"`
	Fresh    bool    `json:"fresh"`
}

type NodeSummary struct {
	Name           string `json:"name"`
	IP             string `json:"ip"`
	Ready          bool   `json:"ready"`
	Unschedulable  bool   `json:"unschedulable"`
	DiskPressure   bool   `json:"disk_pressure"`
	MemoryPressure bool   `json:"memory_pressure"`
	PIDPressure    bool   `json:"pid_pressure"`
	GPUCount       int64  `json:"gpu_count,omitempty"`
}

type NodeDisk struct {
	Node         string   `json:"node"`
	Instance     string   `json:"instance"`
	Mountpoint   string   `json:"mountpoint"`
	Device       string   `json:"device"`
	FSType       string   `json:"fstype"`
	IsDataDisk   bool     `json:"is_data_disk"`
	Used         int64    `json:"used"`
	Avail        int64    `json:"avail"`
	Capacity     int64    `json:"capacity"`
	Percent      float64  `json:"percent"`
	InodePercent *float64 `json:"inode_percent"`
	Age          *float64 `json:"age"`
	Fresh        bool     `json:"fresh"`
}

type WarningEvent struct {
	ObjectUID  string `json:"object_uid,omitempty"`
	ObjectKind string `json:"object_kind,omitempty"`
	Namespace  string `json:"namespace"`
	Reason     string `json:"reason"`
	Object     string `json:"object"`
	Message    string `json:"message"`
	LastSeen   string `json:"last_seen"`
}

type CollectorError struct {
	Source string `json:"source"`
	Error  string `json:"error"`
}

type MetricSummary struct {
	Used     float64 `json:"used"`
	Capacity float64 `json:"capacity"`
	Age      float64 `json:"age"`
}

type Incident struct {
	Resources    *PodResources   `json:"resources,omitempty"`
	Kind         string          `json:"kind"`
	Namespace    string          `json:"namespace"`
	Name         string          `json:"name"`
	UID          string          `json:"uid,omitempty"`
	Phase        string          `json:"phase,omitempty"`
	Ready        *bool           `json:"ready,omitempty"`
	Restarts     *int32          `json:"restarts,omitempty"`
	OptIn        bool            `json:"opt_in,omitempty"`
	Reason       string          `json:"reason"`
	Percent      *float64        `json:"percent,omitempty"`
	InodePercent *float64        `json:"inode_percent,omitempty"`
	Metric       *MetricSummary  `json:"metric,omitempty"`
	Diagnostics  *PodDiagnostics `json:"diagnostics,omitempty"`
	Node         *NodeSummary    `json:"node,omitempty"`
	Disk         *NodeDisk       `json:"disk,omitempty"`
	Automatic    bool            `json:"automatic,omitempty"`
	Disposition  string          `json:"disposition,omitempty"`
}

type StorageClassInfo struct {
	Name       string `json:"name"`
	Expandable bool   `json:"expandable"`
}

type Capabilities struct {
	AIDecisionGate     bool               `json:"ai_decision_gate"`
	NodeDiskMonitoring bool               `json:"node_disk_monitoring"`
	ChangeCorrelation  bool               `json:"change_correlation,omitempty"`
	LogSpikeDetection  bool               `json:"log_spike_detection,omitempty"`
	AgentRuntime       string             `json:"agent_runtime"`
	Demo               bool               `json:"demo"`
	LocalCeiling       LocalCeiling       `json:"local_ceiling"`
	StorageClasses     []StorageClassInfo `json:"storageclasses"`
}

type ControllerStatus struct {
	Pending        int `json:"pending"`
	PolicyRevision int `json:"policy_revision"`
}

type AuditEvent struct {
	ID          string  `json:"id"`
	TS          float64 `json:"ts"`
	Action      string  `json:"action"`
	Target      string  `json:"target"`
	Status      string  `json:"status"`
	Detail      string  `json:"detail"`
	ResourceUID string  `json:"resource_uid,omitempty"`
	Before      any     `json:"before,omitempty"`
	After       any     `json:"after,omitempty"`
}

type CommandAck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Report is the payload POSTed to /agent/report on ObserAI Hub.
type Report struct {
	Version          string           `json:"version"`
	Environment      string           `json:"environment"`
	PodCount         int              `json:"pod_count"`
	Pods             []PodSummary     `json:"pods"`
	PVCInventory     []PVCItem        `json:"pvc_inventory"`
	Volumes          []VolumeMetric   `json:"volumes"`
	Nodes            []NodeSummary    `json:"nodes"`
	NodeDisks        []NodeDisk       `json:"node_disks"`
	Incidents        []Incident       `json:"incidents"`
	RecentChanges    []ChangeContext  `json:"recent_changes,omitempty"`
	WarningEvents    []WarningEvent   `json:"warning_events"`
	Errors           []CollectorError `json:"errors"`
	Capabilities     Capabilities     `json:"capabilities"`
	ControllerStatus ControllerStatus `json:"controller_status"`
	Proposals        []any            `json:"proposals"`
	Audit            []AuditEvent     `json:"audit"`
	Acks             []CommandAck     `json:"acks"`
}

type AIDecision struct {
	ID         string  `json:"id"`
	Status     string  `json:"status"`
	Reason     string  `json:"reason"`
	Model      string  `json:"model"`
	Confidence float64 `json:"confidence"`
	Expires    float64 `json:"expires"`
}

// HubResponseMessage is the verified message inside Hub's signed envelope.
type HubResponseMessage struct {
	IssuedAt            float64               `json:"issued_at"`
	ExpiresAt           float64               `json:"expires_at"`
	Environment         string                `json:"environment"`
	Revision            int                   `json:"revision"`
	Policy              Policy                `json:"policy"`
	Commands            []HubCommand          `json:"commands"`
	AIExecutionRequired bool                  `json:"ai_execution_required"`
	Decisions           map[string]AIDecision `json:"decisions"`
}

type HubCommand struct {
	ID      string  `json:"id"`
	Action  string  `json:"action"`
	Expires float64 `json:"expires"`
}
