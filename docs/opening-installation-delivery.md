# 安装交付与状态查询（运行说明）

生产链路：受信宿主 `installation-delivery.mjs`（WorkBuddy 平台侧）→ 私有 stdin → `kiwi-catalog-opening-receipt` → `opening_installation.record_installation` 落库 → `kiwi-catalog-opening-pair`（signer+worker）等设备后签发 → 设备绑定后首次公开经 `KIWI_CATALOG_OPENING_CONTROL_SOCKET` 回调宿主签名。本文只说明 Catalog 侧的两个私有命令与所需进程，宿主侧见 `kiwi/integrations/hosts/workbuddy/kiwi-merchant-buddy/platform/INSTALL-DELIVERY.md`。

## kiwi-catalog-opening-receipt（已有，不变）

- `--db <已初始化隔离库>`，从 stdin 读一份 ≤16 KiB JSON：正向 `{receipt, signature}`；失权 `{installation, control_loss, signature}`（配 `--control-loss-ack`）。
- 应答单行 `{"status":…}`：`recorded`/`held` 退出码 0；`rejected`/`conflict` 退出码 2；`unavailable` 退出码 1。只在持久化提交后返回 `recorded`。

## kiwi-catalog-opening-status（本轮新增，只读）

供受信宿主交付进程的 `--status` 模式查询安装的真实阶段。无网络接口、无写入、无迁移；stdin 只收 `opening_ref`，不接受任何回执、签名或身份凭证以外的内容。

```
echo '{"opening_ref":"sha256:…"}' | kiwi-catalog-opening-status --db <已初始化隔离库>
```

- stdin 仅接受 `{"opening_ref":"sha256:<64 hex>"}`，重复键、多余字段、超长一律 `rejected`（退出码 2）。
- 应答单行，`status` 有三种互斥形态：
  - 字符串 `"unknown"`：该库内没有此 `opening_ref`（未登记或无对应申请记录）。注意与店主原申请的 `awaiting_deployment` 不同——后者是「已登记、尚待签发部署授权」，`unknown` 是「本库完全无此安装」。
  - 对象 `{"state":…,"control_review_required":…,"signing_pending":…}`：该库已登记且投影可核验时返回（退出码 0）。`state` 见下；`control_review_required` 与 `signing_pending` 为布尔值，`needs_review` 下实际签发等待值 `signing_pending` 为 `false`（签发流程已被暂停等待控制权复核，而非仍在等待设备）。
  - 字符串 `"unavailable"`：库不可用（退出码 1）。
- `state` 复用所有者侧同一投影（`opening_center`）：`awaiting_deployment`、`awaiting_device`（等待设备）、`issued`（已签发）、`authorized`、`bound`（已绑定）、`published`（已公开）、`canceled`、`expired`、`needs_review`（含控制权失效持有）。该状态只是只读回执投影，不授予、不证明任何经营权；签发（`issued`）与设备领取（`awaiting_device`→`authorized`）、已绑定（`bound`）、名片公开（`published`）是相互独立的阶段，逐一达成而非一次授予。

## 运行要求（生产）

1. `kiwi-catalog-opening-pair`（或独立 signer+worker）需在隔离库上运行，负责「等待设备→签发部署授权」；由受信上层提供一次性密钥管道。
2. Catalog API 进程设置 `KIWI_CATALOG_OPENING_CONTROL_SOCKET=<宿主 state-dir>/publish.sock`，首次公开控制质询才会送达宿主。socket 不可达时首次公开被拒（`OPENING_CONTROL_UNVERIFIED`），运行时可重试同一 revision。
3. 公开环境变量与 `kiwi-catalog-opening-receipt` 要求一致：`KIWI_CATALOG_PUBLIC_BASE_URL`、`KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX`、`KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX`、`KIWI_CATALOG_OPENING_ARTIFACT_DIGEST`（host ≠ issuer）。
4. 失权通知：宿主 `control-loss-delivery.mjs --once|--watch --state-dir … --receiver <kiwi-catalog-opening-receipt> --db <库>`，与安装交付可共用私有目录。

外部依赖边界：交付与状态查询均为本机子进程调用；除上述既有公开环境变量外无新增网络、公网接口或数据库 schema 变更。
