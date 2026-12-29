# Go Agent 采集能力与 LangChain 工具清单

适用范围为 `agent_runtime=go-informer` 的上报。当前根因诊断只注册了可选的 `search_incidents`。下表其余工具名均为建议，未注册。**查询最新上报可以直接复用 Hub 数据，实时补采需要新的数据通道。**

## 从集群到诊断

1. [采集器](../agent-go/internal/collector/informer.go) 在本地策略指定的命名空间监听 Pod、PVC、Event、ReplicaSet 和 Deployment，集群级监听 Node 和 StorageClass。完整 Kubernetes 对象留在 Agent 端。
2. [上报循环](../agent-go/internal/hub/runner.go) 默认每 10 秒采集一次，验证已有动作并生成提案，按 [Report 协议](../agent-go/internal/protocol/types.go) 上报。发生执行或命令回执时可能再次发送同一份采集数据。
3. [Hub 接收逻辑](../hub/hub.py) 按环境覆盖 `environments.payload`，用 `seen` 记录接收时间。审计和回执分别进入 `audit` 和 `commands`。告警、决策和诊断分别处理当次上报。环境为 active 且距上报不足 60 秒才显示在线。
4. [根因诊断](../hub/diagnostics.py) 只对符合条件的 Pod 异常入队。每次上报最多新建 2 条，按环境、命名空间、工作负载、原因、退出码和版本去重，冷却 30 分钟。之前缺日志而本次有日志可提前重试。入队证据保存在 `ai_diagnostics.evidence`，后续工具读取的最新快照可能已变化。

## 可复用的数据

下表的“自动”指符合条件时已进入 Pod 根因诊断。运维问答另行拼接上报数据，有长度限制。

| 建议工具 | 已上报字段 | 可回答的问题与边界 | 诊断现状 |
|---|---|---|---|
| `get_deployment_changes` | `recent_changes[]`、`incidents[].diagnostics.recent_change` | 前后版本、镜像差异、变更原因、时间、回滚建议。env、resources、command 只标记变化类别，无法还原具体值 | 自动，优先使用故障内嵌变更 |
| `get_argocd_sync` | 变更内的 `argocd`、独立 ArgoCD 变更 | 最近同步状态、短提交号、前一版本、操作人和路径。与 Deployment 共用最近 20 条上限，不能查任意历史版本 | 已关联时自动 |
| `get_pod_status` | `pods[]`、`incidents[]` | 阶段、就绪、重启次数、UID、异常原因。摘要上限 1000，`pod_count` 也在截断后计算。通过 resources 上报所在节点与直接引用的 PVC | 当前异常自动 |
| `get_pod_log_excerpt` | `incidents[].diagnostics` | 异常容器、退出码、终止原因、脱敏日志片段。每轮跨命名空间最多 3 份异常 Pod 诊断，重启后先取 previous，再尝试 current，最多读 45 行、8192 字节 | 自动，可能缺失 |
| `get_log_spike` | `diagnostics.error_spike` | 发版 30 分钟内，按命名空间每轮最多抽样 4 个 Deployment，各取新版本一个就绪 Pod 的首个容器。统计 60 秒错误数、基线和高频签名 | 命中时自动 |
| `get_warning_events` | `warning_events[]` | 全部观察范围合计最近 100 条 Warning，新版本包含对象类型与 UID，旧报告按名称匹配 | 自动附带最多 8 条相关事件 |
| `get_node_status` | `nodes[]`、Node 异常 | Ready、禁止调度、磁盘/内存/PID 压力、GPU 数量。DCGM 可选，Xid 异常只在事件原因中体现 | 自动关联所在节点状态及压力 |
| `get_node_disks` | `node_disks[]` | 挂载点、容量、使用率、Inode、数据年龄和新鲜度，最多 500 条 | 自动关联所在节点磁盘 |
| `get_pvc_usage` | `pvc_inventory[]`、`volumes[]`、`capabilities.storageclasses` | 申请量、状态、存储类、可扩容性及可用的实测用量 | 自动关联同命名空间的引用卷 |
| `get_collection_status` | `seen`、`errors[]`、`capabilities`、`controller_status` | 接收时间、部分采集错误、能力标记、策略版本、待验证动作数。不能据空错误列表判定全部采集成功 | 可补充 |
| `search_incidents`（已有） | Hub 的 `long_term_memories` | 同环境历史故障及处理结果。仅包含符合写入条件的案例，不能枚举全部实时异常 | 默认预检索，设置 `DIAG_MEMORY_TOOL=1` 后按需调用 |

## 节点、磁盘和 PVC 已有的使用路径

这三项监控和告警均已实现。新版 Go Agent 和 Hub 还会自动将相关证据提供给 Pod 根因诊断。工具名表示未来可供模型按需调用的接口。

| 数据 | [控制台](../hub/static/app.js) | [告警引擎](../hub/alerts.py) | [AI 自愈决策](../hub/decisions.py) |
|---|---|---|---|
| 节点 | 环境列表显示节点数 | 检查 NotReady 及磁盘、内存、PID 压力 | 无独立节点修复提案 |
| 磁盘 | 展示挂载点、容量、使用率、Inode | 取空间与 Inode 使用率较高值判断阈值 | 无独立磁盘修复提案 |
| PVC | 展示请求量、使用率、存储类、能否扩容 | 按卷使用率判断阈值 | [扩容提案](../agent-go/internal/remediate/executor.go) 附带异常和匹配 UID 的卷信息 |

[运维问答](../hub/hub.py) 会把活跃告警和环境快照一起放进当前证据，序列化后截取前 20000 个字符。大集群的节点和存储明细可能被截断。若要提高问答准确性，优先按问题筛选已有快照中的目标资源。

## 接入顺序与约束

- **关联范围。** Pod 摘要和 Pod 异常均携带 `resources.node_name` 和可选的 `resources.pvc_claims`。后者仅包含 Pod spec 中直接声明的 PVC，无法证明挂载成功，也无法确定某块节点磁盘就是 PVC 的底层设备。控制台的异常 Pod 表展示这两个字段。
- **诊断快照。** Hub 从当次上报构建 `resource_context`。按节点名选取最多 8 个磁盘，优先新鲜数据，再按空间和 Inode 使用率的较大值排序。按命名空间和名称选取前 12 个去重后的 PVC，清单与指标 UID 不匹配时丢弃该指标。超出部分记录省略数。旧版 Agent 缺少关联字段时沿用原有诊断。Prometheus 只有容量时不生成用量，缺时间时标记为过期。
- **无日志异常。** Pod 的 FailedMount 或 FailedAttachVolume 事件在命名空间、名称和 UID 都匹配时可触发诊断，仍受原有去重和入队上限约束。
- **再扩展跨工作负载排查。** 变更、Warning、日志片段已自动进入当前故障上下文。新增工具主要服务于查询其他工作负载或补充关联事件。查询变更应同时查故障内嵌数据和顶层列表，按环境、命名空间、资源类型、工作负载及版本去重。
- **需要扩展采集的场景。** Service/EndpointSlice、任意容器实时日志、CPU/内存时序曲线、完整发布历史均无法从当前快照可靠获得。分别需要增加监听与 RBAC、受限日志查询、指标范围查询或变更持久化。当前 Go Agent 会拒绝未支持的命令。
- **工具边界。** 由 Hub 绑定环境并校验可见命名空间。仅返回白名单字段、采集来源、接收时间和已知限制，区分未采集、过期、可能截断和确实无匹配。当前动态模式仅允许一次工具调用，新增工具时需要考虑一次返回多类关联证据。驱逐 Pod、扩容 PVC 和执行回滚均不作为诊断工具开放。

## 容易误判的细节

- [变更关联](../agent-go/internal/collector/changes.go) 比较现存 ReplicaSet，时间取自 ReplicaSet 创建时间，复用旧版本回滚时可能偏早。ArgoCD 通过集群级 Application 列表读取，优先按标签或跟踪标识匹配，再按目标命名空间与同名应用匹配。独立同步记录可能涉及观察范围外的目标命名空间，查询时必须过滤。请求失败可能继续使用缓存。
- [日志突增](../agent-go/internal/collector/logspike.go) 至少需要 5 条错误，正基线时还需达到约 3 倍。版本切换会重置基线，零基线不能证明发布前没有错误。
- [Prometheus](../agent-go/internal/collector/prometheus.go) 地址非空时执行预设查询。安装器默认配置地址，显式置空才走 [Kubelet Summary](../agent-go/internal/collector/kubelet.go)。Prometheus 请求失败时不会在同轮切换到 Kubelet。GPU 查询失败可能没有错误记录。
- [长期记忆](../hub/long_term_memory.py) 保存符合条件的执行或验证结果，以及成功的模型问答。诊断检索排除问答。查询历史 AI 诊断应读取 `ai_diagnostics`，查询执行明细应读取 `audit`。
