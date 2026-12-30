# 发版后 Pod 崩溃（CrashLoopBackOff / 缺配置）标准处置 SOP

## 适用信号
- Deployment 在最近 120 分钟内发生 Revision 升级或 ArgoCD 同步（`recent_change.minutes_ago <= 120`）。
- 容器退出码非 0（常见 ExitCode=1 / 2），崩溃日志出现缺失环境变量、配置解析失败、依赖连接拒绝或启动 Panic。

## 标准处置步骤
1. **确认变更相关性**：交叉核对崩溃日志报错关键词与 `recent_change` 中的镜像 Diff、环境变量变更及 ArgoCD 操作人。
2. **优先止血回滚**：若确认为本次发版引入且非外部基础设施故障，**优先执行精准回滚命令**（直接使用 `recent_change.rollback_cmd`）：
   - `kubectl -n <ns> rollout undo deployment/<workload> --to-revision=<prev_rev>`
   - 若由 ArgoCD 托管且开启 Auto-Sync，回滚后需同步回退 GitOps 仓库或在 ArgoCD 执行 `argocd app rollback`，防止自动同步再次覆盖。
3. **补齐配置再发布**：核对新版本新增的 ConfigMap / Secret / 环境变量项，验证通过后再重新灰度上线。
4. **重启评估**：代码或配置缺陷导致的启动崩溃，**单纯重启 Pod 无法根治**（`restart_helpful=false`）。
