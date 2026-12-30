# 节点磁盘满 / Inode 耗尽与 PVC FailedMount 排查 SOP

## 适用信号
- Pod 长时间处于 `ContainerCreating` / `Pending` 且无容器日志，同时存在 UID 匹配的 `FailedMount` 或 `FailedAttachVolume` Warning 事件。
- `resource_context` 显示所在节点 `disk_pressure=true`，或某宿主机挂载点 `percent >= 85%` / `inode_percent >= 90%`（且 `fresh=true`）。

## 标准处置步骤
1. **严禁盲目归因发版或重启**：挂载与宿主机磁盘/Inode 问题通常与业务发版无关，回滚或重建 Pod 无法解决底层存储瓶颈。
2. **核验指标新鲜度**：仅基于 `fresh=true` 的磁盘与卷指标下结论；对过期或缺失指标必须说明不确定性。
3. **定位并清理宿主机空间/Inode**：
   - 空间满：登录对应节点使用 `du -sh <mountpoint>/*` 排查大日志或未清理镜像；
   - Inode 耗尽（`no space left on device` 但空间未满）：排查 `<mountpoint>` 下海量小文件/临时缓存目录；
   - 若为 `local-path` 共享盘且无法安全清理，评估扩容底层块设备（如 ZFS `zfs set volsize` + `resize2fs`）或迁移至资源充足节点。
4. **检查 PVC 绑定与 CSI 状态**：确认 PVC `phase=Bound` 且未发生跨可用区卷挂载冲突。
