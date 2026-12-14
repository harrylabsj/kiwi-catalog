# WorkBuddy 新店接入许可

此路径是本地开发候选。Catalog 默认不接受自动开店许可。没有可信签发方时，设备请求继续停留在待授权状态。

## 授权边界

开店服务在核实用户已授权开店、账号已验证且当前应用归该商家控制之后，为单个接入请求签发一次性许可。该签发方尚未在真实 WorkBuddy 环境接通。不得拿部署链接、分享码、登录昵称或由模型填写的字段替代归属证明。不要给聊天模型、通用商家网关或商家实例分发签发私钥。

Catalog 在完成设备签名、时效和防重放检查后，读取受信服务提供的许可。只开放已有的绑定、名片发布和心跳权限，不授予运营、Excel 发布或支付权限。已有绑定、历史绑定或已发布商品需按原店处理。不能用开店重启已暂停或撤销的业务。

## Catalog 授权中心（schema 66，本地候选）

WorkBuddy 提供会话、账号侧应用清单和托管能力，Catalog 保存本人同意并决定是否签发，Kiwi Merchant Runtime 负责接待和经营。公开资料属于目录，首批 Excel 留在本机，经营权限仍由原实例独立授予。首次公开后，店主走原店治理流程。

### 商家会话接口

读写均须原商家的已验证、有效登录 Cookie。写请求的 Origin 必须与配置的 HTTPS Catalog 来源完全一致。账号和商家取自会话。页面与 API 不接收应用目标或签发材料。响应禁止缓存。

| 操作 | 请求与结果 |
|---|---|
| `POST /v1/accounts/store-openings` | 提交 16–96 位不透明 `request_id`、`profile`（name、description、organization、version），可带 `batch`（digest、rows 和可选的 visible_sheet）。同一账号同一请求号重试返回原单。改内容、已有原店记录或另有未撤回申请返回 409 |
| `GET /v1/accounts/store-openings/{opening_id}` | 只读本人申请。以 `current` 查询未撤回的原单。无匹配返回 404，不能据此另开店 |
| `POST /v1/accounts/store-openings/{opening_id}/confirm` | 仅接受明确编号与正文 `{"intent_digest":"sha256:…"}`。确认冻结资料及可选首批摘要，30 分钟内办理，重试不延期 |
| `POST /v1/accounts/store-openings/{opening_id}/cancel` | 同一编号和摘要。首次公开前撤回原申请，连同原接入和符合条件的绑定一起撤销。已公开或目标冲突时返回 409 |

私有门户扩展的 `/portal/openings/{opening_id}` 提供本人核对、确认、撤回与刷新。登录后只返回原申请。打开页面没有写入效果。批次保存带 `sha256:` 前缀的文件摘要与正整数行数。明确选择工作表时，`visible_sheet` 为 1 到 128 的整数，按原文件中可见标签的顺序从 1 开始，跳过隐藏表。工作表名、原文件、路径和单元格都留在设备。同一文件换成行数相同的其他工作表也会改变确认摘要。确认批次不授予商品写权限。

`awaiting_consent` → `awaiting_deployment` → `awaiting_device` → `issued` → `authorized` → `bound` → `published`。以原接入记录核对后续进度，`published` 仅表示首次名片已公开。遇到 `expired`、`canceled` 或 `needs_review` 停止自动办理。进度查询不交换设备凭据。

### 原申请续办和私有签发

- 店主会话读取的 `request_ref` 是规范化数组 `["kiwi.opening-request.v1", merchant_id, request_id]` 的 SHA-256。宿主按可信账号范围和稳定操作编号生成请求号。创建响应丢失后先读取 `current`，核对原请求、公开资料与批次，不将最新申请直接当作本次请求。返回给模型的状态不包含该引用、原编号或账号凭据。
- 连接器的 `catalog_store_state=pending` 仍拦截新申请。仅同账号确认有效、尚未登记安装回执或分配设备且无原店记录时，返回 `opening_ref`。取规范化数组 `["kiwi.opening-resume.v1", merchant_id, opening_id, intent_digest]` 的 SHA-256。可信宿主独立读取原单，核对引用、账号、有效期、店名与指定表格，再查完整账号下的原店。单独一个引用不能批准开店。
- 兼容原 v1 直接签发时，`services/opening_issuer.py` 的 `issue` 只供内部工作进程调用。独立适配器签署 `kiwi.workbuddy-deployment.v1`，覆盖账号与商家、申请及摘要、完整账号清单与历史店数量、应用与部署编号、控制权、安装状态、目标与运行制品摘要、设备、来源、公钥指纹、代次、名片及有效期。要求平台证据公钥 `KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX` 与 Catalog 许可公钥 `KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX` 不同，两个制品摘要均须匹配 `KIWI_CATALOG_OPENING_ARTIFACT_DIGEST`。未配置或校验失败不签发。
- 私钥只由隔离签名器持有。外层签名域为 `kiwi.catalog-opening.v1`，绑定申请、同意内容、证据摘要和原 v1 许可。许可不超过 300 秒且不超出同意和证据的剩余有效期。设备持钥轮询后，许可消费、原接入授权与审计同时提交。沿用原接入挑战与名片发布协议。
- `opening_intents`、`opening_consents`、`deployment_evidence`、`opening_audit` 是增量表。证据仅保存摘要、关联编号与签名许可。首版未接正式凭据托管、真实平台回执投递和独立审计归档。已经进入中心的商家不会退回旧文件许可，旧配对和未迁入的文件演练单独验证。
- 跨仓使用 Kiwi 的 `node scripts/verify-enrollment-cross-repo.mjs --opening-center`。验证使用临时测试签名器、模拟平台清单及本地程序目录。不能证明真实托管运行版本、平台身份或外网可达性。正式环境须在授权后单独验证。

### 先核实原应用，再由 Catalog 匹配设备

新增的 `kiwi_catalog.services.opening_installation` 只在可信服务进程中调用。部署侧不需要读取 Runtime 的设备请求，也不接收 Catalog 数据库账号编号、申请内部编号、设备码、接入编号、会话 Cookie 或许可私钥。没有新增用于提交回执或触发签发的公共 HTTP 接口。

1. 平台适配器独立核查原账号下的完整应用清单、原应用控制权、部署完成状态、运行制品和从原应用观察到的公开名片。将签名的 `kiwi.workbuddy-installation.v1` 回执交给 `record_installation`。此步骤只保存验签通过的安装事实，不发接入凭据。重复投递完全相同的原回执只返回已记录，不延期。
2. Catalog 依据 `merchant_id`、`opening_ref`、本人确认摘要和原账号反查唯一申请。受理后停止对连接器返回应用保留引用。门户显示 `awaiting_device`。本次安装已占用的应用编号、部署编号、来源和密钥不能再分配给其他申请。即使在设备到达前撤回，也必须保留已安装应用的历史，不把商家当成空店。
3. 独立工作进程按页调用 `process_pending(db_path, sign=sign, after=cursor)`，默认每页 50 笔，单页上限 100 笔。返回的 `next` 为 0 表示本轮结束，下一轮重新从 0 查起。回执和设备可按任意顺序到达。每次签发前重新验签、核对已批准制品、有效期、店主、撤回状态和审计摘要。仅处理店主确认后同一来源和公钥指纹的唯一有效接入。候选有冲突时不按最新时间选取。没有候选时只等待。
4. 匹配后继续核对应用资料版本、实际公钥、代次、端点及完整名片。授权签名同时覆盖原始安装证据摘要和最终唯一接入编号。首次签发与审计同时提交，后续轮询沿用持钥验证。签发进程无须浏览器授权会话，接收回执的进程不持有签发私钥。
5. 已撤回、失效、未核验或存在冲突时不继续签发。异常时返回 `needs_review`，重新核对原记录。仍在有效期内、恢复原账号或修正签发配置后可重新扫描原单。授权过期后没有自动重新签发。正式的接收渠道、独立密钥托管、扫描任务与平台归属核验须按环境另外配置。

| 签名字段 | 约束 |
|---|---|
| purpose、audience、merchant_id、opening_ref | 固定安装用途，目标 Catalog 的 HTTPS 来源，原商家与保留应用时的申请引用 |
| app_id、deployment_id、runtime_origin | 独立核验的应用、唯一部署及 WorkBuddy 运行来源，不从链接推断应用编号 |
| inventory_scope、inventory_complete、prior_stores | 账号级全量清单，排除本次保留应用后无原店 |
| control_verified、installed、artifact_digest、running_digest | 平台核实管理权和安装状态，目标与运行摘要均匹配固定候选 |
| key_thumbprint、card_digest、generation、service_epoch | 实测公开密钥及完整名片摘要，正整数部署和服务代次 |
| issued_at、expires_at | Unix 秒，签发不早于本人确认，安装证明有效期至多 300 秒。开店许可不超出证明与同意的剩余窗口 |

schema 66 新增 `opening_installations` 和匹配索引。保留 v65 原有申请和许可。安装表保存上述限定字段及签名，拒绝额外字段。独立签发器不可直接签署聊天文本、门户传来的任意内容或应用自报状态。原 v1 直接签发与文件许可不能覆盖已受理的安装。

### 独立接收命令和后台扫描进程

这两个入口随 Catalog 安装包提供，只在可信服务端调用。不会启动 HTTP 服务，也不会自动新建或升级数据库。使用已有 schema 66 的隔离库。接收命令、扫描进程与设备轮询共用原单记录。开店私钥只保留在独立签名器中。

| 入口 | 行为 |
|---|---|
| `kiwi-catalog-opening-receipt --db <隔离数据库>` | 仅从标准输入读取一份不超过 16 KiB 的 UTF-8 JSON，顶层仅含 `receipt` 与 `signature`。重复键、夹带配置或额外内容一律拒绝。签名覆盖原始回执规范化后的字节。只在持久化完成后返回 `recorded`，不触发签发 |
| `kiwi-catalog-opening-worker --db <隔离数据库> --signer-socket <绝对路径>` | 按页扫描未办结的有效安装记录。默认每页 50 笔，扫描完一轮等待 2 秒。使用 `--page-size` 指定 1–100 笔、`--interval` 指定 0.25–30 秒。加 `--once` 只遍历一轮，重启从头核对未办结记录 |

两个进程只需配置目标来源 `KIWI_CATALOG_PUBLIC_BASE_URL`、部署适配器公钥 `KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX`、开店许可公钥 `KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX` 和可信程序摘要 `KIWI_CATALOG_OPENING_ARTIFACT_DIGEST`。两把公钥须独立。密钥、凭据与回执正文不放入命令行。接收端返回 `recorded` 时退出码为 0，存储不可用为 1，拒绝或冲突为 2。

签名器由运行环境单独提供。仅使用受保护的本机 Unix 流式套接字，路径使用真实绝对路径。父目录归进程用户所有，其他用户和组不可访问，例如权限 0700，套接字归同一用户。每次新建连接，写入一次 `kiwi.catalog-opening.v1` 规范化 JSON 和一个换行。签名器须独立限制用途与调用方，只对换行之前的原始字节做 Ed25519 签名，回复 128 个小写十六进制字符和换行。进程本地验签，通信限时 3 秒。该进程不提供通用签名接口或本地私钥回退。

- 读取候选和等待签名不占 Catalog 写锁。同一数据库的扫描进程用单独的 `.opening-worker.sqlite` 文件协调。签名返回后重读原申请、确认状态、签名回执和设备，逐字节比对签发内容。撤回、失效、换店或出现多个候选时不提交。重复扫描已办结记录不再请求签名。
- 签名器离线、无响应或回复错误时保留原申请，不标记为店主拒绝。连续故障按退避间隔重试。收到 SIGTERM 或 SIGINT 后停止取新记录。进程异常退出时由外部进程管理器恢复。若签名器已签名而进程在写库前退出，恢复后可能再次请求签名，最终有效许可由数据库唯一约束和原单复核保证。
- 输出为事件与计数。就绪表示进程已初始化，签名器是否可用须另行核对。单次扫描完成返回 0，需要重试或进程故障返回 1，配置无效返回 2。以 `issued`、`awaiting_device`、`canceled`、`needs_review` 等计数区分办理结果。环境中尚未配置真实签名服务、托管平台回执来源和生产进程管理。

## 新店等待许可时不进入旧配对流程

新开店时，WorkBuddy 托管来源和开店资料摘要共同标识这类申请。该标识只决定应走的办理流程，不证明应用归属或授权有效。账号服务状态如能关联到这笔待授权申请，仍返回 `catalog_store_state=pending`，但不提供旧配对地址和对应的过期时间。尚未关联账号的申请仍须通过原申请查询，不能只凭目录空记录另开店。

在等待时访问原有门户的配对详情或尝试人工确认，返回 409。应回到原 WorkBuddy 申请核对进度。不能以人工配对代替签发方的证明。未得到匹配许可时，保留待授权状态，不建立绑定。之后可由原设备凭匹配的可信许可继续。

使用数字资料版本的旧店仍可按原方式配对。此次调整不迁移已有记录、不补发授权、不更改已发布店铺的绑定。真实应用管理权、签发与撤销投递仍需分别核实。

## 关联首次公开资料与原应用

自动开店沿用设备签名请求的 `public_profile_revision`。其值为双方分别计算的版本摘要。下列字段按既有 enrollment 规范化规则计算 SHA-256，结果附加 `sha256:` 前缀。

| 字段 | 取值 |
|---|---|
| purpose | `kiwi.workbuddy-opening-profile.v1` |
| app_id | Runtime 使用安装请求内的原应用编号，Catalog 使用独立签发方签名的应用编号 |
| runtime_origin | 原应用的规范 HTTPS 来源 |
| key_thumbprint | 通过持钥验证的 Runtime 公钥指纹 |
| generation、service_epoch | 本次接入的部署代次和服务代次 |
| card_digest | 已冻结的完整公开名片摘要 |

Catalog 还核对名片内的 Ed25519 公钥及密钥编号是否对应设备接入签名。编号、来源、版本、名片或密钥不一致时保持待授权，不创建绑定或消耗许可。轮询请求体不能替代创建时已签名的版本。

此检查仅证明两份数据一致。正式签发方仍须从受信平台独立取得应用归属和部署回执。先更新 Catalog 验证端，再配套更新 Runtime。原来只带数字版本的自动开店请求无法获得本路径许可，不能通过自动重发补救。已建立的绑定和正常人工授权流程不变。

## 从批准到首次公开持续核对原账号

通过独立许可的新开店申请继续使用现有的设备授权、绑定和名片接口。Catalog 在内部将这次接入凭据与获批的账号、商家、目录智能体、应用资料版本、运行来源、密钥、授权代次和名片摘要关联。凭据对外仍是不透明字符串，原接入表仍只持久化接入凭据摘要。绑定时使用的签名和外部端点挑战继续保留。

- 设备重复查询、发出绑定挑战前以及挑战返回后的提交事务中，重新读取原账号状态和店铺归属。停用、失去验证、换账号或获批资料版本不匹配时，停止推进。不能用当前能登录的另一个账号替代原账号。
- 在创建和激活首次名片时，分别核对提交内容和库内待激活版本的实际摘要。只有获批的完整名片可公开。创建版本成功与公开生效分开判断。
- 在原接入授权有效期内，恢复相同账号及原有权限后可以继续原申请。许可文件已由签发方清理不影响原授权重查。失效、撤销或换店时不能自动重新发起。
- 这些额外核对适用于本版本签发的新自动接入凭据。传统配对和先前按传统方式派生的凭据保留原有处理。已有店铺不做数据迁移。此功能不提供 WorkBuddy 应用归属证明，也不签发平台许可。

## 开店后继续核对原账号

自动开店完成后，Catalog 在处理签名请求时继续核对原账号、绑定和授权状态，覆盖商品读取与发布、回执重查、下架、名片激活、心跳及开店进度。账号被替换、停用、失去验证或接入授权被撤销时拒绝操作。原账号恢复且原授权仍有效时，可以继续使用原店，重复发布返回原回执。此检查无需保留一次性许可文件，也不会因初次接入凭据到期而停止正常经营。

## 旧店商品首次上架

已保存的店内商品可经已授权的桌面端和商家云首次发布。此操作与开店接入许可分开。目录端复用原有的绑定签名发布接口，增加可选的签名意图 `create_only`。意图必须来自已验证的签名，沿用当前绑定、治理、额度和幂等要求。先在隔离环境验证目录端，再接入配套商家云与桌面端。

在同一发布事务内，只要商家目录中已存在同一商品的记录，就不能用此意图改动，包括在架、已撤回和平台暂停的商品。遇到唯一键冲突时重新核对。只有匹配原请求的幂等重放才可返回原回执，不会再次写入。旧服务拒绝该意图时，不降级为普通更新或恢复上架。未改变原发布、下架、恢复与修正的权限。

## 隔离验收

用临时目录、临时账号及临时密钥测试，运行以下命令。

```sh
python -m pytest -q tests/test_store_opening.py tests/test_enrollment_pairing.py tests/test_enrollment_security.py
```

在相邻 Kiwi 仓构建后运行 `node scripts/verify-enrollment-cross-repo.mjs --store-opening`。测试脚本模拟可信的部署签发方，验证从开店授权到签名上架和买家搜索的链路。原有不带参数的验证继续覆盖传统配对。

### 带真实本机 Runtime 的原单演练

在相邻 Kiwi 仓库构建后运行 `node scripts/verify-store-journey.mjs --catalog-center --preflight --named-worksheet --inline-receipt --recovery-proof --restart --lost-deployment --installed-runtime --lost-first-receipt`。该命令使用临时账号与模拟店主同意。加 `--browser-review` 时使用相邻私有门户扩展，由本机浏览器在一次性回环页面完成测试申请确认。默认安装回执先到。独立测试设备先到及撤回时，去掉 `--lost-first-receipt`，改用 `--device-first --lost-catalog-review --cancel-before-publish --lost-opening-decision`。全部使用本地测试数据和签名，不能用于真实商家。

## 旧文件许可的私有接口

两个设置同时提供时才接受许可。由部署者在 Catalog 端单独配置，不能从 HTTP、用户上传或会话参数设置。

- `KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX` 是受信开店服务的 Ed25519 公钥，以 64 个小写十六进制字符表示。
- `KIWI_CATALOG_OPENING_RECEIPTS` 是受保护的绝对目录，Catalog 只需读取。签发方原子放入文件 `<enrollment_id>.json`，不能由商家自行写入。过期文件由签发方清理。

文件含 `approval` 与 `signature` 两个字段。后者是对前者规范化字节的 Ed25519 签名，使用十六进制表示。许可的完整字段见 `services/store_opening.py` 及跨仓测试。用途固定为 `kiwi.open-new-store.v1`，绑定目标 Catalog、已验证账号、商家、应用、接入编号、HTTPS 来源、公钥指纹、运行代次、服务代次、名片摘要和授权动作。时效不超过 300 秒。签发方须自行从可信渠道确定这些事实，不能回签调用方任意提供的请求体。

旧文件通道本身不需要新增公共接口或迁移表。业务授权与现有接入状态变更在同一事务完成。匹配失败不会消耗接入授权，后续仍参照现有设备签名与限流处理。

## 旧文件许可在首次公开前的撤销

店主可在可信签发方的受保护渠道撤回开店同意。当前只实现 Catalog 处理端和隔离测试，真实平台的本人确认、签发与投递仍须接入。该处理端不会撤回 Excel 选择、删除应用、使已公开店铺停业或变更历史商品。

1. 签发方保留原始 `approval` 对象。将 `<enrollment_id>.cancel.json` 原子写入同一个受保护目录。外层仅含 `cancellation` 和 `signature`。签名使用原受信密钥对 `cancellation` 的规范化字节签名，编码与开店许可相同。撤销对象仅含下面四项。

   | 字段 | 值 |
   | --- | --- |
   | `purpose` | `kiwi.cancel-new-store.v1` |
   | `approval` | 原许可完整内容，含原目标、账号、应用和原始时间 |
   | `issued_at` | 不早于原许可签发的 UTC 秒级整数时间戳 |
   | `expires_at` | 最多 300 秒后失效 |

2. 在 Catalog 受信进程内调用 `kiwi_catalog.services.store_opening.cancel_opening(db_path, enrollment_id)`。数据库须已存在且版本匹配。**只有调用提交成功才算撤销**。写文件、删除许可文件、关闭桌面会话均不代表撤销。这里没有目录监听器、公共 HTTP 接口或聊天工具。
3. 首次轮询前同时核对原许可文件，避免认领未归属申请。授权后按原审计摘要核对，允许原许可已过期或已清理。失败时保留原状态。签发方应查询原申请，未核实前不能承诺撤销成功。超时可对同一原许可重签撤销通知。
4. 提交在同一事务中取消申请、递增授权代次并记审计。若已绑定，只撤销该申请的原绑定并同步端点，保留已写入的名片草稿。成功返回 `status=canceled`。首次 `changed=true`，重复处理返回 `changed=false`。已经公开、人工配对、换绑冲突或其他不匹配按冲突处理。已公开店铺另走本人确认的暂停、撤回或断开流程。

本地回归见 `tests/test_store_opening.py`。跨仓测试在 Kiwi 仓库执行 `node scripts/verify-store-journey.mjs --cancel-before-publish --restart --lost-deployment`。模拟签发只在测试临时目录中进行。客户端目前能确认名片未核实，不能仅凭通用失败提示认定开店许可已撤销。

## 原设备只读查询开店进度

在获得商家读权限的原实例侧，使用 `POST /v1/enrollments/device/opening-status` 查询首次开店。它和领用许可的 `/device/token` 分开，查询只记录请求频率和防重放信息，不读取待领用的许可文件，不发放凭据，不创建店铺、绑定或名片。

- 正文只有 `enrollment_id`。沿用设备接入的签名头和原私钥，签名覆盖请求方法、上述固定路径、`kiwi-catalog` 受众、原接入编号、设备码摘要、应用资料版本摘要、密钥编号和指纹、签发时间、失效时间及随机数。无需在正文或 URL 提交设备码和接入凭据。
- 有效应答只有 `request_nonce` 和 `opening_status`。原设备须核对本次随机数。拒绝不匹配的实例、版本、密钥或重放。读不到、响应不完整、旧目录不支持或网络中断均按待核实处理。
- `pending` 表示原请求尚在有效授权窗口，或自动授权及原账号仍有效并在等待首次公开。它不授予权限。只有原申请的取消状态和独立签发方的撤销审计一致时才返回 `canceled`。普通治理暂停、已公开、授权失效等均返回 `unverified`。营业、名片公开和商品上架仍分别核对各自的原始回执。
- 先更新 Catalog，再更新原应用和桌面端。查询失败时不降级调用授权轮询。正式平台的应用归属证明及签发方投递流程仍须独立验收。

## 先查原店，再决定是否开店

`GET /v1/accounts/me/service-status` 使用当前商家连接器的授权身份，调用方不传商家编号。响应中的 `catalog_store_state` 仅表示该身份在 Catalog 能查到的记录。不要用商品数、当前任务下的应用数或 `onboarding.status` 单独判断是否可以新开店。

| 状态 | 处理 |
| --- | --- |
| `recoverable` | 仅有一条未撤销绑定，且当前有效。账号、接入记录、原服务和已发布名片一致。用返回的线索核对原店，禁止另开 |
| `multiple` | 有多条未撤销绑定。请本人选择原店，不能按新旧自动猜测 |
| `pending` | 原申请正在等待确认或绑定，查回原申请 |
| `intent_only` | 只有开店进度记录，先核实原任务 |
| `history` | 有历史记录但不足以找回，包括仅有已撤销绑定或已下架商品的情况。保留原数据，核实原店 |
| `unverified` | 归属或账号未核实。暂停办理 |
| `no_catalog_record` | 当前目录没有记录。仍须由可信宿主确认当前 WorkBuddy 账号的完整店铺清单为空、控制原应用，并取得所需的本人授权 |

只有 `recoverable` 才返回找回所需的 `card.origin`、`agent_id`、`binding_ref` 和 `card_revision`。其中 `binding_ref` 是与 Kiwi 对齐的原绑定摘要，不能用于授权。客户端须先比对本机保留的绑定和名片版本，再让原实例签名响应本次随机挑战。任一项改变都应重新核对。

先更新 Catalog，再更新商家网关、桌面端和可信宿主。旧接口缺少新字段时不得推断目录为空。宿主如已接入目录核对，应在准备和提交前重查同一账号。账号不一致、证据丢失、出现原店或在途申请时，停止提交。跨仓隔离验证使用 Kiwi 的 `node scripts/verify-store-journey.mjs --inline-receipt --recovery-proof --installed-runtime --restart --lost-deployment`。平台分配、授权与部署均为模拟，不能替代真实托管验收。
