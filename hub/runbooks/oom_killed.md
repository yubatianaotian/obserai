# 容器 OOMKilled（退出码 137）内存排查与扩容 SOP

## 适用信号
- 容器终止原因为 `OOMKilled` 或 `exit_code=137`（SIGKILL by cgroup OOM killer）。

## 标准处置步骤
1. **区分偶发峰值与持续泄漏/限额偏低**：
   - 若伴随发版（`recent_change.minutes_ago <= 120`），优先检查新版本是否引入内存泄漏、大对象缓存或 JVM/Go 内存参数改动，必要时先回滚；
   - 若无近期发版且频繁 OOM，说明当前容器 `resources.limits.memory` 偏小或存在流量增长/内存泄漏。
2. **JVM / Python / Go 专项核对**：检查 JVM `-Xmx` 是否超过容器 limit（建议不超过 75%）、Go `GOMEMLIMIT` 是否匹配 cgroup 限额。
3. **受控扩容**：按 GitOps 规范评估提升内存 Limit（推荐阶梯式上调 +25% 并观察 15 分钟无 OOM），同时采集 heap profile 排查内存泄漏。
4. **重启评估**：持续 OOM 单纯重启只会循环被杀（`restart_helpful=false`）。
