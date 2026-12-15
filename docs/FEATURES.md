# kiwi-catalog 功能文档

> 状态：对应 `main` 分支当前实现（2026-09-17 基线，718 passed；
> v0.4 Product-first Commerce Discovery + 商家接入/账号体系 +
> M0 商家公开资料已落地；2026-11-01 补充 0.5.13 开放询价中继端点）。
> 本文描述**已实现**的功能面，不含设计文档中规划但未落地的部分
> （如 PG/Redis 多实例限流、验证阶梯的第三方互操作证据、FTS/vector 搜索）。

kiwi-catalog 是 Kiwi A2A 商业协商网络的 **Agent Catalog 服务**——从
shopping-cli 抽离的独立部署目录（切割分水岭：**不含托管协商与 marketplace
域**）。它回答两个问题：*「网络里有哪些可协商的 commerce agent，它们的
状态如何，是否可信」*（Agent 域），以及 *「谁可能有我要的商品/能力」
*（v0.4 Listing 域，Product-first Commerce Discovery）*。

---

## 1. 核心能力总览

| 能力域 | 入口 | 说明 |
| --- | --- | --- |
| 注册/发布 | `POST /v1/agents/register` + hosted 发布面 | self_registered / hosted 两类来源；一商家一 agent；public-only 白名单字段落库 |
| 验证 | `POST /v1/agents/{id}/verify` / `refresh` | §6 五阶验证阶梯 + 三正交状态域 + 持久验证队列 |
| 发现/搜索 | `GET /v1/agents/search` | 多维度硬过滤 + 确定性排序 + cursor 分页 |
| 治理 | `suspend` / `reinstate` / `claim` | admin 处置、owner 认领、审计事件、双维度限流 |
| Listing（v0.4） | `POST /v1/listings/publish` + `/v1/listings/search` | ProductListing/CapabilityListing 发布、搜索、下架、恢复（public-only discovery projection） |
| Listing 治理联动 | agent `suspend` | owned Listings 同事务置 SUSPENDED + 搜索 join 排除（DoD #12） |
| 商家公开资料（M0） | `POST /v1/merchant-publications` + `/v1/merchant-publications/search` | 账号会话发布的 public-only 声明快照（draft/published/withdrawn）；买家按商品词检索，`inquiry_available=false` |
| 公开商家主页 | `GET /m/{merchant_id}` | 匿名只读 HTML（公开读限流；`?page=N` 分页，单页 50 件）：已发布公开资料 + ACTIVE 商品；无外部 `shop_url` 也可用，不含私有数据/分享码 |
| 观测 | `GET /health` + CLI `stats` / `doctor` | §24 runtime metrics |

## 2. API 面

### 2.1 双栈实现

`create_catalog_app()` 优先返回 **FastAPI** 应用（全部 catalog 路由与
fallback 共享同一 handler 层）；FastAPI 不可用时回退 **fallback ASGI**。
两条栈的响应/异常映射行为一致（有测试锁定）。

### 2.2 路由清单

| 方法 | 路径 | 功能 |
| --- | --- | --- |
| GET | `/health` | 健康检查 |
| GET | `/v1/agent-catalog/agents` | 列出 catalog agents（legacy 面） |
| GET | `/v1/agent-catalog/agents/search` | 搜索（legacy 面，支持 q/category/skill/capability/protocol/hosting-mode/verification-status/verified-after/cursor） |
| GET | `/v1/agent-catalog/agents/{id}` | 单个 agent 详情 |
| GET | `/v1/agent-catalog/merchants/{merchant_id}/agents` | 按商家列出 agents |
| POST | `/v1/agent-catalog/agents/register` | 注册 self_registered agent（legacy 面） |
| POST | `/v1/agent-catalog/agents/{id}/refresh` | 显式刷新（重抓 profile + 重跑阶梯） |
| POST | `/v1/agent-catalog/agents/{id}/verify` | 同步跑验证阶梯 |
| POST | `/v1/agent-catalog/agents/{id}/claim` | owner 认领（domain-control / hosted 身份证明） |
| GET | `/v1/agent-catalog/agents/{id}/domain-challenge` | 读取/签发 domain-control challenge 文档（商家/管理员鉴权） |
| POST | `/v1/agent-catalog/agents/{id}/domain-challenge/rotate` | admin 轮换 challenge（旧文档立即失效） |
| POST | `/v1/agent-catalog/agents/{id}/suspend` | admin 处置：挂起 |
| POST | `/v1/agent-catalog/agents/{id}/reinstate` | admin 处置：恢复（保留 verification_level 与 freshness；折叠状态重验证，证据未失效不丢级别） |
| GET | `/v1/agents` | 列出（v1 面，三态域过滤） |
| GET | `/v1/agents/search` | 搜索（v1 面：三态域 + KTH destination_type 词表过滤） |
| GET | `/v1/agents/{id}` | 单个 agent（v1 面） |
| POST | `/v1/agents/register` | 注册（v1 面，public-only 白名单 + 词表校验） |
| POST | `/v1/agents/{id}/refresh` / `verify` / `claim` | v1 面对应动作 |
| GET | `/v1/hosted/agents/{id}/agent-card.json` | hosted 发布面：Agent Card |
| GET | `/v1/hosted/agents/{id}/ucp` | hosted 发布面：UCP profile |
| GET | `/v1/listings/search` | Listing 搜索（v0.4：JSON1 结构化过滤 + agent join 排除 + 确定性排序 + cursor） |
| GET | `/v1/listings/{id}` | 单个 Listing（public-only 投影） |
| GET | `/v1/agents/{id}/listings` | publisher 自查（支持 `?freshness_state=STALE` 过期项） |
| POST | `/v1/listings/publish` | 发布/upsert Listing（owner token + 五步幂等 + digest 去重锚点） |
| POST | `/v1/listings/{id}/withdraw` | publisher 主动下架 |
| POST | `/v1/listings/{id}/reinstate` | SUSPENDED → ACTIVE（publisher/governance） |
| POST | `/v1/merchant-publications` | 商家公开资料：保存草稿/确认发布（**账号会话**，非 owner token；merchant_id 取自服务端会话） |
| GET | `/v1/merchant-publications/search` | 公开检索（仅 published 且未过期；按商品名/类目；cursor 分页；`inquiry_available=false`） |
| GET | `/v1/merchant-publications/{id}` | 公开详情（匿名仅 published 未过期；商家本人可见自己的 draft/withdrawn） |
| POST | `/v1/merchant-publications/{id}/withdraw` | 撤回（账号会话 + 归属校验，终态） |
| GET | `/m/{merchant_id}` | 公开商家主页（匿名 HTML；别名 `/merchants/{merchant_id}`、`/merchant/{merchant_id}`；公开资料/商品，无私有数据） |
| PUT | `/v1/agents/{id}/public-inquiry-consent` | 写入开放询价设置（当前活动绑定私钥签名；`granted` + `terms_version`） |
| GET | `/v1/agents/{id}/public-inquiry-consent` | 开放询价授权状态（签名读；`granted` / `policy_active`，无凭据） |
| GET | `/v1/agents/{id}/public-inquiry` | 开放询价可用性（未授权 404；仅 `{available, catalog_agent_id}`） |
| POST | `/v1/agents/{id}/public-inquiry` | 开放询价签名中继（6 个 JSON-RPC 方法、原始 body ≤64KiB、30/min/IP） |

### 2.3 v1 面（`/v1/agents/*`）与 legacy 面（`/v1/agent-catalog/*`）

两套面共享同一存储与服务层：

- **legacy 面**：`verification_status` 单列过滤（折叠投影）；
- **v1 面**：三正交状态域（`verification_level` / `freshness_state` /
  `administrative_state`）+ `handoff_destination_types` 精确词表过滤，
  `hosting_mode` 接受 canonical + legacy 别名，响应经 contract schema
  （`additionalProperties: false`）校验。

### 2.4 商家公开资料（M0，`/v1/merchant-publications/*`）

没有部署 Merchant Agent 的注册商家，用**账号会话**（非 owner token）发布
public-only 的商家/商品声明快照，买家按商品词公开检索：

- **状态域**：`draft`（私有草稿）→ `published`（公开可搜）→ `withdrawn`
  （撤回，终态）；`expires_at` 到期后自动退出搜索与匿名详情；
- **public-only 白名单**：注册账户的电话/邮箱/凭据绝不进入公开投影——
  表结构本就不存账户联系方式，写入侧另做私密字段扫描（明显的邮箱/手机号
  模式 fail-closed + 审计 `merchant_publication_private_field_rejected`）；
- **会话归属**：`merchant_id` 一律取自服务端会话（客户端传值无效）；
  同一商家同名商品重复发布 = 幂等更新既有行（版本递增，不产生重复主体；
  `(merchant_id, lower(title))` 非撤回行部分唯一索引数据层兜底）；
- **不生成虚假能力**：公开资料不产出 Agent Card、A2A 端点或实时报价标记；
  搜索/详情投影恒带 `inquiry_available=false`（第 1 版商家走既有
  Agent/Listing 链路实时询价）；
- 按商家限流（env `KIWI_CATALOG_PUBLICATION_RATE_LIMIT_PER_15MIN`，默认
  30/15min）；发布/更新/撤回均落 `audit_events` 审计。

### 2.5 开放询价中继（`/v1/agents/{id}/public-inquiry*`，0.5.13）

WorkBuddy 新发布的接待服务默认开放询价，运行时使用已验证的活动绑定记录设置。商家可在工作台暂停。分享码代管由商家按需确认。成功响应与中继 502 均为 `Cache-Control: no-store`。

- **授权**：`PUT .../public-inquiry-consent` 请求体固定为
  `{"binding":{"binding_id":...},"consent":{"granted":bool,"terms_version":"open-inquiry-v1"}}`，
  须由当前活动 binding 私钥签名（JWS claims 覆盖 method/path/audience/body_digest/
  catalog_agent_id/binding_id/key_id/runtime_origin/service_epoch）。`GET` 为同签名读，
  返回 `{"granted","policy_active","terms_version"}`。`granted:false` 幂等：从未授权
  或重复撤销均返回成功。
- **可用性**：`GET .../public-inquiry` 要求开放询价已开启、当前绑定和名片有效，并能解析到允许的接入路线。Auto 模式下从未配置分享码的 WorkBuddy 可由目录无码中继。
  可用时返回 `{"available":true,"catalog_agent_id":id}`；否则 404。
- **中继**：`POST .../public-inquiry` 仅接受带 `content-type` / `content-digest` /
  `signature` / `signature-input` 的 JSON-RPC 2.0（方法白名单 `SendMessage` /
  `GetTask` / `ListTasks` / `CancelTask` / `message/send` / `tasks/get`）；原始 body
  ≤64KiB（FastAPI 与 fallback 双栈一致），重复签名头 400。目录把原始字节与签名头
  经 pinned DNS/TLS 转发到当前绑定的 `/a2a`，按接入方式附加有效分享码。转发头使用签名协议的白名单。
- **失败**：上游非 200、响应形状不符或回显分享码统一 502 固定信封
  `{"jsonrpc":"2.0","id":...,"error":{"code":-32000,...}}`；不泄露 URL/门禁凭据，
  服务端只记录自有固定码与净化后的 agent 标识。
- **限流**：中继按 IP 30/min（独立事务，拒绝也计数）；可用性面走公开读预算。
- **撤销**：`granted:false` 立即写 `revoked_at`；换绑或暂停发布会关闭公开路线。撤销代管会关闭依赖该分享码的路线。
- **定性（transport-only）**：这是相对「买家与商家直连」基线的**显式例外**。目录只
  转发已签名字节，不解析条款、不生成/修改报价、不裁决、不保存磋商状态；但报文（含
  询价与报价）对目录可见；需要经过分享码门禁时，由目录代填分享码。对外统一表述为「目录不裁决、
  不存储」，不得表述为「目录看不到磋商内容」。方法与响应白名单、授权复核、残余风险
  与变更门槛见 harrylabsj/kiwi 的 `docs/open-inquiry-transport-contract.md`。

## 3. 验证阶梯（§6）

### 3.1 五阶证据链

```
discovered → profile_valid → domain_verified → agent_verified → commerce_verified
```

每阶由对应 stage 推进（`_stage_domain` / `_stage_identity` / `_stage_commerce`），
不可跳级；profile 抓取失败只动 freshness（保留最后已验证级别与快照）。

### 3.2 三正交状态域（v0.3 §7）

| 域 | 取值 | 语义 |
| --- | --- | --- |
| `verification_level` | discovered → commerce_verified（5 阶） | 证据链级别，只进不退（除非重验证重入） |
| `freshness_state` | fresh / stale / unreachable | profile 新鲜度 |
| `administrative_state` | active / suspended / rejected | 治理处置（终态，可经 reinstate / 重新注册恢复） |

商品搜索 `/v1/listings/search` 返回的 `agent.freshness_state` 与名片接口按同一心跳时限判断。超过时限后，商品仍可被搜索，商家近期在线状态显示为 `stale`。商品本身的 `listing_freshness_state`、发布状态和内容摘要保持不变。读请求不会刷新心跳。

legacy `verification_status` 保留为**折叠投影**（优先级 rejected > suspended >
unreachable > stale > level），legacy 消费方与指标继续读它。任何写入口
（insert / update / set_verification_status）都经 `_domains_for_legacy_status`
同步三域，折叠与三域永不漂移（有回归测试锁定）。

#### WorkBuddy 商家运行时保活

保活默认关闭。只有部署方显式开启、主机在许可名单内，且商家已单独同意目录保活、分享参数代管和原店绑定有效时，调度器才可发出请求。切换探测路径不会取得授权，也不会启动调度器。

会话版在核对目标应用的健康端点后，可由部署方设置 `KIWI_CATALOG_KEEPALIVE_PROBE=livez`。每次只访问已绑定主机的 `/livez`，要求 HTTP 200、JSON 中 `ok` 为真且含运行时 Node 版本。平台登录页、取址占位页、重定向及格式异常均算失败，不再访问工作台。未配置该选项时沿用原来的 `merchant` 模式。选项不接收任意地址或路径。

请求成功仅表示探测已送达。上线验收需另行核对签名心跳是否持续更新，以及买家入口能否按最新状态工作。停用时关闭调度器或由商家撤回保活授权，无需修改店铺商品或名片。

### 3.3 持久验证队列（v3.0-P4）

- 有界内存队列 + **ledger 写穿**（`verification_queue_tasks` 表）；
- 每任务独立 SQLite 连接（不跨线程共享）、每任务 wall-clock 超时；
- 超时后 supervisor 通知 runaway 线程放弃（**不再改写 ledger 结果**，
  与调用方拿到的 timeout 一致）；
- crash recovery：安全 pending 行可恢复入队；running 没有可靠未执行证据，重启后视为效果未知，保持同 agent 跨 kind 围栏，不自动重驱或按 TTL 清除。未知结果需人工核对效果；当前没有生产自动清 claim / admin 重驱 API。
- 队列满 → fail-closed（注册仍成功但显式标注未入队，可稍后 verify）；
- 单任务异常不杀 worker（并发预算不丢失）。

<a id="verification-queue-operations"></a>

**队列运维。** 同一数据库只运行一个调度器。异常退出后，可用
`kiwi-catalog --db /path/to/catalog.sqlite catalog verification-queue list` 列出未决任务。
确认业务写入是否已经提交，并在调度器与执行线程都退出后，用
`catalog verification-queue resolve --task-id <id> --outcome completed|discarded`
记录结果，然后启动服务。队列在数据库目录中以 `<db>.verification-worker.sqlite`
持有进程锁。服务账号需要写入该目录，运行时应保留锁文件。进程退出或被
SIGKILL 终止后，内核释放数据库锁；锁文件仍可能留在目录中。

### 3.4 profile 抓取（SSRF-safe fetcher）

- socket 级防护：先解析全部 IP 逐一校验（含 IPv4-mapped IPv6、CGNAT、
  metadata 端点），连接直打已校验 IP（**DNS rebinding 免疫**）；
- 重定向完整复验且 fail-closed、端口/scheme 白名单、流式 1MiB 截断、
  JSON 深度/节点双限；
- **条件请求**：带 etag/last-modified 抓取，304 → 复用最新快照的 raw JSON
  （内容未变不重新解析、不失败）；
- secret 扫描：profile 含 secret-like 字段即拒绝，绝不落库（扫描命中
  64 上限同样 fail-closed——第 65 个起不静默放行）。

### 3.5 信任模型与证据语义（消费方必读）

verified 级别是**自证语义**，消费方须按证据强度理解（审查 P2 明确化）：

- **domain_verified**：证明「canonical 域上两个 well-known 路径返回
  200/304」**且**域名发布了一份回指**本 catalog_agent 行**的
  challenge（`https://{domain}/.well-known/kiwi-catalog-agent.json`，
  含 `catalog_agent_id` 与 `challenge`）。签发/读取：
  `GET /v1/agent-catalog/agents/{id}/domain-challenge` 或
  `kiwi-catalog catalog challenge <id>`。站点发布后的 challenge 可公开读取，
  签发后 90 天到期。到期前用 `kiwi-catalog catalog challenge <id> --rotate` 或
  管理员 `POST /v1/agent-catalog/agents/{id}/domain-challenge/rotate` 签发新值，
  替换域名上的文件后重新验证。文件撤下、凭据失效或到期会在复验时反映到状态；
  域名移交或怀疑泄漏时应立即轮换。
  存量说明：升级前已通过 domain 阶段的非 hosted 行标记为 `legacy`，保持旧
  语义且不阻止新规则；**新注册行**没有 challenge 一律不能通过 domain 阶段。
  未绑定的 `legacy` 行在 owner 读取 challenge 或发起 claim 时会自动轮换签发
  新 challenge（在此之前 `--rotate` 是唯一出口），发布后即可完成认领。
  这关闭了「一域多商家时第二行指向受害者真实 card/ucp 克隆已验证身份」的
  路径（审查 P1-12）。well-known 200 本身仍只是域可达性，不是内容公证。
  同域存在多个 active agent 时，证据 details 记录 `shared_domain_agents`
  计数供运营核查（不改变公开 wire 契约）。
- **agent_verified**：身份绑定在解析阶段由 `assert_same_domain` 强制
  （card/ucp 内容声明的 url 必须与抓取源同域）——评估器基本是复检。
- **commerce_verified**：**纯自证**——UCP 自报的任意非 a2a/ucp namespace
  能力字符串（默认归入 agent 自身域名 namespace）+ §5.1 hosting 不变式
  （hosted 需非空 runtime agent id）。无端点存活探测、无外部证明。

含义：`commerce_verified` 描述「该 agent 声称并托管了商业能力」，不是
「其商业能力经第三方验证」。/v1/agents 的 `verification_level`、搜索排序
rank 0 均按此语义解读。后续版本计划在 commerce 阶增加对 UCP endpoints
的存活探测以提升证据强度。

## 4. 治理与安全

### 时间戳约定

业务状态和迁移使用秒级带时区 UTC ISO 文本。限流的窗口和清理字段使用
不带后缀的 UTC ISO 文本，保持历史比较口径。商家公开动态使用带时区的
微秒级 UTC ISO 文本，并在同一商家内严格递增，以推进订阅水位。
写入或比较同一字段时沿用该字段的格式。

### 4.1 认证

| token | 来源 | 用途 |
| --- | --- | --- |
| admin token | `KIWI_CATALOG_ADMIN_TOKEN` | suspend/reinstate/verify（moderation）；运营后台/审核 API 在私有扩展 kiwi-catalog-admin |
| catalog-owner token | `KIWI_CATALOG_OWNER_TOKEN_SECRET` 派生 HMAC | claim/refresh（owner 语义，请求体 `owner_token` 字段） |
| verification worker token | `SHOPPING_VERIFICATION_WORKER_TOKEN` | 验证 worker 动作 |

### 4.2 幂等与限流（SQLite 原子实现）

- 写端点幂等：`agent_catalog_write_idempotency` 表（endpoint+actor+key →
  request_hash 冲突检测，replay 返回首次响应）；
- 双维度限流：per-actor 写限流（env 可配）+ 公共注册 per-domain 限流
  （`agent_catalog_register_limits`）；`limit<=0` 的 env 误配回退默认值
  （不静默关闭限流）；
- 请求体大小上限（`KIWI_CATALOG_MAX_REQUEST_BODY_BYTES`，1KB–16MB）。

### 4.3 审计

所有写动作（注册/验证/挂起/认领/刷新）落 `audit_events` 影子表，
带 actor 与结构化 details。

## 5. 数据模型

30 张表（`db/models.py` 单一 SCHEMA 源 + `db/migrations.py` 迁移链 v1–v30，
两路径产出同一表集合，有测试锁定）：

- **catalog 域**：catalog_agents（含三域列 + handoff_destination_types）、
  agent_endpoints、agent_capabilities、agent_skills、agent_profile_snapshots、
  agent_verifications；
- **治理域**：agent_catalog_register_limits、agent_catalog_write_idempotency、
  agent_catalog_write_rate_limits、a2a_inbound_idempotency、
  verification_queue_tasks、agent_trust_observations；
- **listing 域（v10）**：commerce_listings（listing 类型/owner 绑定/upsert
  key 双轨/JSON 投影列/发布与新鲜度状态；partial unique 兜底行级幂等）；
- **商家公开资料域（v29，M0）**：merchant_publications（账号会话发布的
  声明快照；draft/published/withdrawn 状态域 + source_kind=merchant_declared
  + 版本/发布时间/有效期；同名幂等 partial unique 兜底）；
- **买家订阅域（v30，M4）**：merchant_public_events（public-only 发布动态
  流；version 按商家单调递增 + created_at 按商家严格递增，买家
  last_seen_at 水位不丢不重；payload 复用 M0 公开投影白名单）、
  buyer_follows（买家显式关注；buyer_subject 不透明字符串，拉取式订阅、
  无推送通道；商家侧只有匿名汇总数字，拿不到买家身份）；
- **影子域**：merchants（public 字段）、audit_events、meta。

要点：

- **弱引用**：对 merchants/agents 外部表无 FK（独立 schema，跨库不依赖）；
  一商家一 agent 由部分唯一索引兜底（服务层给明确 ConflictError）；
- **public-only**：register 只读白名单字段（display_name/hosting_mode/
  handoff/capabilities/skills），未识别字段不落库（完成定义 #8）；
- **幂等 upsert**：`ON CONFLICT` 语义，re-register 即"重新打开"（行政终态
  可恢复，三域一致归位）。

## 6. CLI 面

```
kiwi-catalog catalog search|get|register|verify|refresh|claim|suspend|reinstate|stats|doctor
```

- `search`：与 API 同维度的过滤 + `--format text|json` + cursor 分页；
- `verify` / `refresh`：同步跑阶梯（CLI 侧无队列，直接执行）；
- `suspend` / `reinstate`：admin 处置（`--admin-token`）；
- `stats` / `doctor`：本地 §24 指标与健康检查（doctor 有问题退出码 1）。

## 7. 部署

- **容器**：`Dockerfile`（SQLite 落持久卷）；
- **VM**：`deploy/systemd/kiwi-catalog.service`（systemd 守护 + 环境文件）；
- **存储**：SQLite 是当前服务支持的后端。PostgreSQL 与 Redis 接缝保留为单独工作；
  当前 SQL 和历史迁移面向 SQLite。
- 目标形态是 VM/容器（fetcher 需要真实网络栈），**不要在无网络栈的
  serverless（如 Cloudflare Workers）上部署**。

## 8. 测试与已知边界

- 735 passed（2026-09-17 实测；FastAPI 条件 skip 在本环境 0 skipped）；覆盖：三态域迁移与折叠、幂等/限流、
  SSRF fetcher（含 http 接线/深嵌套/非法端口/慢滴漏时长上限）、secret
  扫描 cap、影子表、仓库抽象防接口漂移、验证队列执行模型（超时/去重/
  ledger 失败）、迁移守卫（v7 重复检测/v8 回填守卫/v11 唯一索引/v29 建表
  幂等/v30 订阅表与版本唯一索引）、权限 0700/0600、Listing 域（publish 契约
  /幂等 upsert/搜索/新鲜度惰性翻转/agent 治理联动/dualstack 对齐）、M0 商家
  公开资料（会话归属/草稿不可见/同名幂等/撤回与过期退出搜索/私密字段拒绝/
  双栈 parity）、M4 买家主动订阅（事件生成与商家版本递增/关注幂等/取消后无
  更新/水位不丢不重/买家隔离/商家匿名汇总无买家身份/限流/双栈 parity）。
- **未实现/接缝**：PG+Redis 多实例限流（P3/P5）；验证阶梯的第三方互操作
  证据（wire 级）；`agent_trust_observations` 的写入方（表已建，消费在
  后续版本）；`reported_external_conversion` 类外部成交指标不在本服务范围；
  FTS/vector/语义搜索（v0.4 §8 MAY）；`/v1/listings/bulk-publish` 与
  listing_public_snapshots 历史快照表（v0.4 §14 optional）；refresh webhook
  （catalog → publisher 主动通知，v0.4 §15.1 MAY）。

### 匿名观察统计与资源预算

搜索关键词仍接受匿名观察，不代表已验证买家或真人。关键词聚合保留最近 7 个 UTC 日期，每日每类最多 1000 个新关键词；已接纳关键词继续累计，超过容量的新关键词仅不计入统计，不影响搜索结果。搜索及公开 publication 详情接入既有可信来源公开读预算（默认每 IP 每分钟 120），与心跳/写预算隔离。浏览计数表示已预算准入的详情请求量，不证明真人或跨 IP 唯一。
