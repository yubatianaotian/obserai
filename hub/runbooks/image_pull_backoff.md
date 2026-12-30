# 镜像拉取失败（ImagePullBackOff / ErrImagePull）排查 SOP

## 适用信号
- Pod 等待原因为 `ImagePullBackOff` 或 `ErrImagePull`，容器尚未启动（无业务日志），Warning 事件包含 `Failed to pull image`、`manifest unknown`、`unauthorized` 或 `x509`。

## 标准处置步骤
1. **对照事件报错细分原因**：
   - `manifest unknown` / `not found`：大概率为发版填错镜像 Tag 或构建流水线未推送成功，优先核对 `recent_change.image_diffs` 并回滚至旧镜像 Tag；
   - `unauthorized` / `401`：检查命名空间内 `imagePullSecrets` 凭据是否过期或未绑定到 ServiceAccount；
   - `timeout` / `x509`：排查节点到镜像仓库的网络策略、代理配置或自签仓库证书信任链。
2. **重启评估**：镜像 Tag 或凭据错误导致的拉取失败，单纯重启 Pod 无法解决（`restart_helpful=false`）。
