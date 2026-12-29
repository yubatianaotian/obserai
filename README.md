# ObserAI — Kubernetes Multi-Cluster AIOps & Change-Correlated Diagnostics

**ObserAI** 是一套面向多集群 Kubernetes 生产环境的轻量级 AIOps 可观测与智能根因诊断平台，采用 **Hub（中心控制台 + 告警引擎 + LLM 根因诊断）+ Edge Agent（集群内只读采集与受控执行）** 架构，原生支持 mTLS 双向认证、HMAC-SHA256 策略信封防篡改与本地安全天花板（Local Ceiling）隔离。

## 系统架构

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
- **变更关联诊断（Change Correlation）**：
  - 直接从 Informer 内存缓存追踪 `Pod → ReplicaSet → Deployment` 版本演进，自动计算容器镜像 Diff（如 `v1.2 → v1.3`）、`env`/`resources`/`command` 改动、`change-cause` 与精准回滚命令（`kubectl rollout undo --to-revision=...`）。
  - 自动关联集群内 ArgoCD `Application` 同步记录（commit 前后对比、同步时间、操作人）。
  - 新版本发布触发故障时自动纳入诊断去重指纹，不被旧版本冷却期吞掉。
- **发版后隐性日志报错突增检测（Post-Deploy Log Error Spike）**：
  - 解决「发版后 Pod 仍处于 `Running 1/1`（0 重启、探针全绿）但业务报错/5xx 激增」的传统监控盲区。
  - 仅针对 30 分钟内刚发版的新版本 Running Pod 抽样扫描近 60 秒增量日志，自动过滤 `errors: 0` / `err=nil` 误报、对报错签名聚类，触发 `PostDeployLogErrorSpike` 后直通 LLM 根因诊断与飞书回滚建议。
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

# 运行全部单元测试（告警引擎、节点磁盘、变更关联、日志突增、通知 Outbox、策略边界等）
python3 -m unittest discover -s tests -v
```
