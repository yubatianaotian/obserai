# 发版后 Running 1/1 静默日志报错突增（Silent Regression）SOP

## 适用信号
- Pod 状态仍为 `Running / Ready=true` 且 `restarts=0`（探针未挂），但新版本 ReplicaSet 在发版 30 分钟内触发 `PostDeployLogErrorSpike`（60 秒窗口报错显著高于基线）。
- 高频去重签名包含 `NullPointerException`、`Exception`、`Traceback`、`HTTP 5xx`、`timeout` 等业务级异常。

## 标准处置步骤
1. **高度警惕隐性回归**：此类故障不会触发传统 K8s 探针重启，但线上业务请求已在持续报错。
2. **关联发版变更与高频签名**：结合 `error_spike.top_signatures` 与 `recent_change` 判断是否为新版本业务逻辑或依赖注入回归。
3. **优先回滚止损**：若报错紧随发版出现且影响核心接口，立即执行 `recent_change.rollback_cmd` 回滚至上一稳定版本，观察错误日志是否归零。
4. **重启评估**：代码回归引起的静默报错，单纯重启 Pod 无效（`restart_helpful=false`）。
