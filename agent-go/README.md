# ObserAI Go Agent (`obserai-agent-go`)

100% 协议兼容 `ObserAI Hub v0.2.0` 的高性能 Go 语言重写版集群采集器。

## 相比原 Python `agent.py` 的核心架构升级

| 维度 | 原 Python `agent.py` | 新 Go `obserai-agent-go` |
| :--- | :--- | :--- |
| **K8s 采集方式** | 每 10 秒全量 `LIST` 轮询所有 Namespace | `client-go` **SharedInformerFactory (List-Watch 增量缓存)**，降低 90%+ APIServer 压力 |
| **连接复用** | 每次 `urllib` 请求新建 mTLS / HTTP 连接 | 持久 HTTP Keep-Alive 连接池（mTLS Hub & Prometheus） |
| **上报频率** | 单周期重复 POST 两次完整 JSON | 单周期精简为 **1 次上报**，Hub SQLite 写锁压力减半 |
| **存储监控双模** | 仅支持 Prometheus | **Prometheus + Kubelet `/stats/summary` 零侵入兜底** + `local-path` 共享盘去重 |
| **变更关联诊断** | 仅上报日志与 Event | 内存零轮询自动关联 **Deployment/ReplicaSet 镜像 Diff + ArgoCD Sync 历史 + 精确回滚命令** |
| **GPU 运维扩展** | 无 | 自动识别节点 `nvidia.com/gpu` 数量，可选检测 **`DCGM_FI_DEV_XID_ERRORS`** 坏卡 |
| **镜像与资源** | Python 镜像 (~120MB) / 运行内存 ~60-100MiB | Distroless 静态单文件 (**~29MB 二进制** / 运行内存 **~20MiB**，非 root 10001) |

## 本地测试、构建与单次采集验证

```bash
# 1. 运行全部单元测试（含 Python HMAC 兼容性、Informer 缓存、变更关联诊断、GPU Xid 探测）
go test -v ./...

# 2. 交叉编译 Linux 静态二进制
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/obserai-agent ./cmd/agent

# 3. 零副作用单次采集验证（输出完整 JSON 报告，不向 Hub 上报）
./bin/obserai-agent --once --observe-ns application

# 4. 构建极简容器镜像
docker build -t obserai-agent-go:v0.2.0 .
```

## 无缝替换现有 Deployment
协议版本保持 `0.2.0`，支持相同的环境变量（`ENVIRONMENT_ID`, `HUB_URL`, `AGENT_TOKEN`, `CLIENT_CERT`, `CLIENT_KEY`, `PROMETHEUS_URL`）和 `--healthcheck` 存活探针；只需将 Deployment 镜像切换为 `obserai-agent-go:v0.2.0` 并将 `command` 改为 `["/usr/local/bin/obserai-agent"]` 即可平滑替换。
