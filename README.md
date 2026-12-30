# ObserAI — Kubernetes Multi-Cluster AIOps & Change-Correlated Diagnostics

**ObserAI** 是一套面向多集群 Kubernetes 生产环境的轻量级 AIOps 可观测与智能根因诊断平台，采用 **Hub（中心控制台 + 告警引擎 + LLM 根因诊断）+ Edge Agent（集群内只读采集与受控执行）** 架构，原生支持 mTLS 双向认证、HMAC-SHA256 策略信封防篡改与本地安全天花板（Local Ceiling）隔离。

## 系统架构

[Go Agent 采集能力、上报限制与 LangChain 工具清单](docs/agent-go-capabilities.md)

```mermaid
flowchart LR
    subgraph Cluster["Kubernetes 生产集群（Edge）"]
        API["kube-apiserver"]
        Prom["Prometheus / node-exporter / DCGM"]
        Kubelet["Kubelet /stats/summary"]
        Argo["ArgoCD Application CRD"]
        Agent["ObserAI Go Agent<br/>(SharedInformerFactory List-Watch)"]
        API -->|List-Watch 内存缓存| Agent
        Prom -.->|主采集: 磁盘/PVC/GPU Xid| Agent
        Kubelet -.->|零侵入兜底: 根盘/数据盘| Agent
        Argo -.->|发布同步历史| Agent
    end

    subgraph Hub["ObserAI Central Hub"]
        Ingest["Hub API (/agent/report)<br/>mTLS + HMAC-SHA256"]
        Alerts["告警规则引擎<br/>(去重 / 静默 / 自动恢复)"]
        Diag["AI 根因诊断器<br/>(变更关联 + 日志突增 + LLM)"]
        Notify["飞书通知 Outbox<br/>(退避重试)"]
        UI["Web 控制台"]
        Ingest --> Alerts --> Notify
        Ingest --> Diag --> Notify
        Ingest --> UI
    end

    Agent -->|单周期 1 次 POST + Keep-Alive| Ingest
    Ingest -->|HMAC 签名策略信封| Agent
```

## 核心特性

- **高性能 Go Agent (`agent-go/`)**：
  - 使用 `client-go` `SharedInformerFactory`（List-Watch 增量缓存）替代周期全量 `LIST` 轮询，大幅降低 `kube-apiserver` 负载。
  - mTLS + Prometheus 持久 HTTP Keep-Alive 连接池，单周期精简为 1 次上报。
  - 多阶段编译至 `distroless/static-debian12:nonroot`（UID `10001`），单文件零运行时依赖，100% 兼容 `ObserAI v0.2.0` 协议。
- **双模节点数据盘监控 + GPU 硬件异常探测**：
  - 优先采集 `node-exporter` 数据盘容量与 Inode 使用率（PromQL 无反斜杠，兼容 Prometheus v2/v3）；未部署 Prometheus 时自动降级至零侵入 Kubelet `/stats/summary` 接口。
  - 自动过滤 `local-path` / `hostpath` 共享盘的重复 PVC 告警，避免告警风暴。
  - 自动统计节点 `nvidia.com/gpu` 容量，并支持可选检测 `DCGM_FI_DEV_XID_ERRORS > 0` GPU 硬件故障。
- **Pod 资源关联诊断**：Go Agent 从 Pod spec 上报节点名和直接引用的 PVC。Hub 自动关联同次上报的节点压力、磁盘空间与 Inode、卷状态和用量。支持通过匹配 Pod UID 的挂载失败事件触发无日志诊断。升级 Hub 和 Go Agent 后生效，无需新增 RBAC 或启用工具调用。
- **变更关联诊断（Change Correlation）**：
  - 直接从 Informer 内存缓存追踪 `Pod → ReplicaSet → Deployment` 版本演进，自动计算容器镜像 Diff（如 `v1.2 → v1.3`）、`env`/`resources`/`command` 改动、`change-cause` 与精准回滚命令（`kubectl rollout undo --to-revision=...`）。
  - 自动关联集群内 ArgoCD `Application` 同步记录（commit 前后对比、同步时间、操作人）。
  - 新版本发布触发故障时自动纳入诊断去重指纹，不被旧版本冷却期吞掉。
- **发版后隐性日志报错突增检测（Post-Deploy Log Error Spike）**：
  - 解决「发版后 Pod 仍处于 `Running 1/1`（0 重启、探针全绿）但业务报错/5xx 激增」的传统监控盲区。
  - 仅针对 30 分钟内刚发版的新版本 Running Pod 抽样扫描近 60 秒增量日志，自动过滤 `errors: 0` / `err=nil` 误报、对报错签名聚类，触发 `PostDeployLogErrorSpike` 后直通 LLM 根因诊断与飞书回滚建议。
- **对标 HolmesGPT 的多步故障调查与 Benchmark 评测体系**：
  - **可插拔只读 YAML Toolset**（`hub/toolsets.yaml` + `hub/toolsets.py`）：将 `k8s_snapshot`、`change_tracker`、`log_analyzer`、`runbook_catalog`、`incident_memory` 抽象为可独立开关、带输出字符预算截断（Context Protection）和执行耗时 Trace 的只读工具集。
  - **团队 SRE Markdown Runbook 目录**（`hub/runbooks/catalog.json` + `*.md`）：按故障症状、退出码与资源信号自动匹配团队专属排障 SOP（发版崩溃、静默日志突增、Inode/FailedMount、OOMKilled、ImagePullBackOff），并在飞书根因卡片展示命中 SOP。
  - **显式 LangGraph `StateGraph` 多步调查状态图**（`hub/investigation_graph.py`）：实现 `triage（确定性分诊路由）→ gather_evidence（Toolset 取证）→ synthesize（LLM 综合）→ verify_guardrails（防幻觉质检与回滚命令核验，条件边最多 1 轮 refine 自修正）`。
  - **自动化 SRE Benchmark 评测套件**（`hub/evals/`）：内置 10 个生产级 K8s 故障评测场景（含过期磁盘反幻觉陷阱、静默日志突增与历史记忆召回），支持离线 CI 回归与 `--live-llm` 真模型打分。
- **受控自愈执行器（Bounded Remediation Executor）**：
  - Go Agent 已内置与 Hub `v0.2.0` 完全对齐的 `evict-pod`（基于 `policy/v1 Eviction` + UID 前置条件 + 实时 APIServer 二次校验）与 `expand-pvc`（RFC 6902 原子 JSON Patch 乐观锁防并发覆盖）。
  - 严格执行 **AI 决策门控**（`confidence >= 0.85` + SHA-256 提案签名绑定 + 有效期校验）、**Write-Ahead 状态预留**（重启不重复执行）、**新副本/扩容后真实观测恢复验证**及 **24 小时失败熔断**。
  - `hub/installer.py` 已内置 Informer `watch` + 只读 ArgoCD `applications` RBAC，配置 `obserai-agent-go` 镜像或 `agent_runtime: go` 即可一键生成原生 Go Agent 清单。
- **纵深安全边界**：
  - 集群侧 `local-policy.json` 定义不可越权的本地安全天花板，Hub 下发策略与本地策略取交集（Effective Policy）。
  - 所有上报日志与错误自动脱敏 `password` / `token` / `Authorization: Bearer` / `api_key`。

## 仓库目录结构

```text
obserai/
├── agent-go/     # Go 语言重写版集群采集器（client-go Informer / 双模磁盘 / 变更关联 / 日志突增 / Dockerfile）
└── hub/          # ObserAI Central Hub v2（Python 中心控制台 / 告警引擎 / LLM 根因诊断 / 飞书通知 / 单元测试）
```

## 快速验证与构建

### 1. Go Agent 单元测试与静态构建
```bash
cd agent-go

# 运行全部单元测试（HMAC 协议兼容性、Informer 缓存、变更关联、日志突增、GPU Xid、脱敏）
go test -v ./...

# 交叉编译 Linux amd64 静态二进制
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/obserai-agent ./cmd/agent

# 零副作用单次采集验证（输出完整 JSON 报告，不上报 Hub）
./bin/obserai-agent --once --observe-ns default

# 构建极简 Distroless 镜像
docker build -t obserai-agent-go:v0.2.0 .
```

### 2. Hub 控制台单元测试与运行
```bash
cd hub
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

# 运行全部单元测试（告警引擎、节点磁盘、变更关联、日志突增、LangGraph 多步调查、通知 Outbox 等）
python3 -m unittest discover -s tests -v

# 运行 10 场景 HolmesGPT 风格 SRE 故障调查 Benchmark（离线 CI 模式 / 加 --live-llm 跑真实大模型）
python3 evals/run_benchmark.py
```

### 3. LangChain 根因诊断与长期记忆

Hub 使用 Python 3.11+ 和支持 FTS5 的 SQLite。配置 `LLM_BASE_URL`（不含 `/chat/completions`）、`LLM_API_KEY` 和可选的 `LLM_MODEL`（默认 `glm-4-flash`）即可启用异步诊断。更新依赖后重启 Hub。

- 默认由 Hub 根据命名空间、工作负载和故障原因检索同环境的历史故障，再由 LangChain 单次调用模型。每次最多附加 5 条案例，合计约 6000 字符。相关日志及检索结果会发送至配置的模型服务。
- 模型支持 OpenAI 工具调用时，可设 `DIAG_MEMORY_TOOL=1`，由模型按需调用只读工具 `search_incidents`，取代默认预检索。每次诊断最多调用一次工具、两次模型，每次请求超时设为 45 秒。超限或输出校验失败时，诊断标记为 error。取消该变量并重启可恢复默认模式。
- 两种模式均使用 Pydantic 校验诊断 JSON。诊断 Agent 没有集群写入工具。运维问答和自愈决策继续使用原有调用路径。
- 长期记忆保存在 `DB_PATH` 指向的 SQLite 数据库，部署时应持久化其所在目录。Hub 从审计记录一次性回填故障案例，并持续记录执行或验证结果、成功的模型问答。使用 FTS5 和 BM25 按环境检索，问答可引用两类记录，诊断和自愈决策仅引用故障。历史恢复记录只说明当时的结果。
