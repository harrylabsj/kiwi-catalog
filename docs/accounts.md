# kiwi-catalog 商家账号、Runtime 连接与商品名额（docs §account）

> 本文记录账号与门户现行行为；Listings 的额度和迁移细节见
> [商品名额](./listing-entitlements.md)。旧 token 分发 API 仍为其他 owner
> 语义和存量数据保留，不属于新商家的商品发布步骤。

## 1. 目标

商家在 kiwi-catalog 上的自助接入面：注册商家账号（**商家名称、电话必填**，
邮箱 + 密码，微信选填）→ 邮箱验证 → 登录。**注册即成为商家**——分配平台
merchant_id 并创建影子 `merchants` 行，同时自动获得 **lite 方案，默认 5 个
同时占用的 Listings 名额**，admin dashboard **无需审批即可见**。邮箱验证后，
商家可完成一次 Runtime 连接确认；名片上线后，Runtime 用活动绑定签名发布、
自查和撤回商品。无需另行申请 Listings 资格，也无需复制 owner token。
Catalog 每次发布都检查账号、绑定、方案额度、内容与治理状态；额度可由本地
管理员调整。未来收费通过更新方案与额度接入，不把额度编码到 token 中。

`/v1/accounts/token-request` 与 `/v1/merchants/*` 的 token 分发能力仍可处理
旧 owner 语义；其审批和 token 状态**不授予新账号 Listings 发布权**。
Listings 旧 owner-token 路径默认关闭，仅无账号存量商家可在迁移期显式开启。

owner token 双路径（`api/auth.py`）：

- **随机 token 落库路径**（v13+，本体系）：`merchant_tokens` 表 active 行 +
  SHA-256 恒时比较；
- **HMAC fallback**（legacy）：`owner_token(merchant_id) = HMAC-SHA256(
  KIWI_CATALOG_OWNER_TOKEN_SECRET, "kiwi-catalog-owner:"+merchant_id)`。

## 2. 数据模型（源码 schema 以 `CURRENT_SCHEMA_VERSION` 为准）

| 表 | 用途 |
| --- | --- |
| `merchant_accounts` | 商家账号（email、PBKDF2 口令哈希、email_verified、merchant_name、phone、wechat、registration_source） |
| `account_sessions` | 登录会话（随机 session token，SHA-256 存储） |
| `merchants` | 商家影子表（admin dashboard 只读；**注册即创建**——`register_account` 经 `ensure_merchant_id` 同步 `insert or ignore`，审批/Agent 注册兜底；存量账号会话解析懒回填） |
| `merchant_applications` | 接入申请（merchant_id、状态 pending/approved/rejected、工单字段） |
| `merchant_application_limits` | 注册/登录/申请/公开资料发布/买家关注限流（per-email / per-actor / per-merchant / per-buyer 15min 窗口） |
| `registration_verifications` | 邮箱先行注册的**预验证**记录（v42）：一邮箱一行。账号还不存在时验证码无处依附（v15 的 `verification_code_hash` 寄生在 `merchant_accounts` 行上），所以单独建表；验码通过后码作废、改发 15 分钟的一次性 `ticket_hash`，建号成功即删行。过期行由 `register/code` 顺手惰性清理 |
| `merchant_tokens` | 签发 token（`token_encrypted` Fernet 加密存储，active/revoked；注册种入空 hash 的 revoked 占位行） |
| `listing_plans` | 方案额度；lite/plus/pro/max/ultra 初始为 5/20/50/100/500，运营可给商家分配 |
| `merchant_listing_entitlements` | 商家方案、资格状态和可选的单商家额度覆盖 |
| `listing_entitlement_audit` | 方案／商家额度调整与迁移回填审计 |
| `usage_metrics` | 令牌使用量（rotated/revoked 等） |
| `merchant_publications` | 商家公开资料（M0，§3.5：账号会话发布的 public-only 声明快照，draft/published/withdrawn；v30 起含 view_count 浏览计数） |
| `merchant_public_events` | 商家公开事件流（M4，§3.6：发布/更新/撤回时服务端生成的 public-only 发布动态，version 按商家单调递增） |
| `buyer_follows` | 买家关注（M4，§3.6：buyer_subject 不透明字符串 + last_seen_at 拉取水位，active/cancelled） |

- 迁移：v13（usage_metrics）、v14（accounts）、v15（邮箱验证）、
  v16（基本信息字段）、v24（忘记密码重置：merchant_accounts 加
  `reset_code_hash` / `reset_expires_at`，与邮箱验证码同机制——SHA-256
  落库 + 15 分钟过期）、v25（联系方式微信：merchant_accounts 加 `wechat`）、
  v29（商家公开资料 merchant_publications，M0）、v30（买家订阅：
  merchant_public_events + buyer_follows + merchant_publications.view_count，
  M4）；v40（商品名额与治理暂停保护）、v41（未自定义的免费默认额度从 10 调整到 20）、v55（五档套餐；旧 free 改名 lite，默认降到 5）、
  v42（邮箱先行注册的预验证表 `registration_verifications`）；
  源码当前 `CURRENT_SCHEMA_VERSION = 47`；线上部署前以实际 `PRAGMA user_version` 和迁移链核对为准，不能假定与源码一致。
- Fernet 密钥派生：`sha256("kiwi-token-fernet:" + KIWI_CATALOG_OWNER_TOKEN_SECRET)`
  ——token 明文永不落盘。

## 3. API

### 3.1 `/v1/accounts/*`（公开注册/登录）

| 路由 | 语义 |
| --- | --- |
| `POST /v1/accounts/register/code` | **邮箱先行第一步**：为尚未注册的邮箱签发 6 位验证码（15 分钟）。邮箱已注册 → 409（明确提示，接受枚举代价换取 UX 清晰）。响应回显 `verification_code`（console 模式） |
| `POST /v1/accounts/register/verify` | **第二步**：校验验证码 → 返回一次性 `verification_ticket`（15 分钟、单次使用）。失败一律同形 403，不区分"没发过码/码错/码过期" |
| `POST /v1/accounts/register` | **第三步**：凭 `verification_ticket` 建号（**商家名称、电话必填** + 邮箱 + 密码 + 微信选填；可选 `source` 注册入口）→ 分配 merchant_id、影子 `merchants` 行和 lite 商品方案（默认 5 个名额）→ **建号即 `email_verified=1`** 并自动登录（`__cookies__`）。ticket 缺失/过期 → 403；邮箱已注册 → 409 |
| `POST /v1/accounts/login` | 校验 + 签发会话（`__cookies__` 透传）；邮箱未验证 → 403 |
| `POST /v1/accounts/verify-email` | 验证码核验（通过后才可登录）。**legacy**：邮箱先行改造后不再有新账号处于未验证态，本端点只服务 2026-10-13 之前的存量账号 |
| `POST /v1/accounts/resend-code` | 重发验证码。**legacy**：同上，且是存量未验证账号唯一的取码途径 |
| `POST /v1/accounts/forgot-password` | 签发密码重置验证码；**防枚举**：邮箱不存在也返回同样的 ok 文案（不发码）；console 模式响应含 `reset_code`，smtp 模式发邮件 |
| `POST /v1/accounts/reset-password` | 重置码 + 新密码改密；账号不存在与码错误统一 403（不区分）；成功后该账号全部会话失效、邮箱标记已验证 |
| `POST /v1/accounts/logout` | 吊销会话 |
| `GET /v1/accounts/me` | 当前会话账号视图，含 `listing_capacity`（方案、状态、已用、总额、可用） |
| `POST /v1/accounts/token-request` | 旧 owner-token 申请 API；不用于新 Listings 流程，门户不提供申请按钮 |
| `GET /v1/accounts/profile` | 会话账号 + 名下 merchants 状态 |

限流：全部走 `merchant_application_limits`、15 分钟窗口。登录链路 per-email
（`register` / `login` / `verify-email` / `resend-code` / `forgot` / `reset-password`）。
**发码与建号额外带 per-IP 前缀桶和全局发信预算**（`register-code:` /
`register-code-ip:` / `register-code-email:global`，`register-verify:` /
`register-verify-ip:`，以及建号侧的 `register:` / `register-ip:`）——发码是未认证
端点向任意地址发信，只靠 per-email 挡不住轮换邮箱的邮件轰炸。

### 3.1.1 邮箱先行注册流程（v42 起）

```
POST /v1/accounts/register/code    {email}              → 发码（邮箱已注册则 409）
POST /v1/accounts/register/verify  {email, code}        → 换一次性 verification_ticket
POST /v1/accounts/register         {email, password, merchant_name, phone, wechat,
                                    verification_ticket} → 建号 + 自动登录
```

顺序是**先证明邮箱归属、再创建账号**：账号一旦存在就是可登录的，"已注册、
邮箱待验证"的中间态对新账号不再出现（老流程下商家一旦中途放弃或填错邮箱，
库里就留下一条永远无法登录、也无法回收的账号行）。

- `verification_ticket` 是**必须**的，且由服务端强制校验——注册页把字段置灰
  只是 UX，绕过页面直接调接口同样建不了号。
- 之所以发一次性 ticket 而不是记一个"该邮箱 15 分钟内已验证"的时间戳：后者
  是一个没有凭据的能力，任何知道该邮箱的人都能在窗口内抢先建号并设自己的
  密码（账号接管）。ticket 只有真正读到过验证码的人持有。
- 验证码邮件仍是 **fail-closed**：发不出去就整个事务回滚，不留半条待验证记录。

### 3.1.2 注册来源（v50 起）

`merchant_accounts.registration_source` 只记录**入口**，取值白名单
`unknown | website | workbuddy | admin | partner | import`，缺省 `unknown`：

- 官网注册页默认提交 `website`；
- WorkBuddy 等入口使用 `/portal/register?src=workbuddy`（页面转成 `source`
  隐藏提交），服务端只接受白名单值，白名单外 → 400；
- 老客户端/直接调接口不传 `source` → `unknown`，不根据 Referer/UA 猜测；
- 存量账号停留在 `unknown`，不做推断性回填；运营后台按「账号来源优先、
  hosted 投影兜底 workbuddy」展示。

### 3.1.3 欢迎信模板（配置文件）

商家首次验证邮箱后发送的欢迎信由 TOML 配置驱动，不需要改代码：

- 包内默认：`kiwi_catalog/templates/welcome_email.toml`；
- 生产覆盖：`KIWI_CATALOG_WELCOME_EMAIL_TEMPLATE=/path/to/welcome_email.toml`
  指向外部文件（例如 `/etc/kiwi-catalog/welcome_email.toml`）；
- 字段：`subject`（主题）与 `body`（正文），正文支持 `{merchant_name}` 和
  `{account_email}` 占位符；
- 每次发信时读取文件，改完下一封即生效；文件缺失/非法只跳过欢迎信并记
  warning，不影响注册结果。

### 3.2 `/v1/merchants/*`（token 分发，owner/admin）

| 路由 | 语义 |
| --- | --- |
| `POST /v1/merchants/applications` | 提交接入申请（**会话鉴权**：2026-08-12 起关闭匿名公开通道——假邮箱直接提交工单被滥用；与 `/v1/accounts/token-request` 同一处理函数，contact_email 取账号邮箱） |
| `GET /v1/merchants/self` | 商家自查（token 即身份；`merchant_id` 参数走 admin 分支） |

审核/签发端点（applications 列表、approve/reject、token rotate/revoke）
已移至私有扩展 `kiwi-catalog-admin`（docs/extensions.md）；本地运营走 CLI
（`catalog merchant applications approve/reject`、`catalog merchant token
rotate/revoke`，与 `services/merchant_tokens.py` 直连）。

### 3.3 admin token 凭据口径（`/v1/admin/*` 已移出开源包）

`/v1/admin/*` 数据 API、`POST /v1/admin/token/rotate` 与后台页面已移至私有扩展
`kiwi-catalog-admin`（docs/extensions.md）。**admin token 凭据口径保留在本包**——
moderation 路径（agent_catalog suspend/reinstate/verify/claim、listings owner 豁免、
cloud_binding 运维兜底、merchants self 的 admin 分支）读同一凭据：

- 表 `admin_credentials` 是**单例行**，只存 SHA-256 摘要；`env` 的
  `KIWI_CATALOG_ADMIN_TOKEN` 只作**首次引导**——一旦有行，旧配置值不再被接受
  （否则轮换对已拿到旧值的人毫无作用）。
- 判定口径统一在 `api.auth.effective_admin_digest(db)`：有行读行、无行读 env；
  **所有**调用点必须带 db 上下文（`db_path` 或 `conn`），漏传 = 那条路径上旧值复活
  ——由 `tests/test_admin_token_rotate.py::test_every_require_admin_token_call_passes_db_context` 静态守住。
- **恢复路径**（丢失新 token / 需要交回配置管理时）：
  `sqlite3 <db> "delete from admin_credentials where credential_id = 1"` + 重启服务，
  env 引导值重新生效。
- 轮换端点在私有扩展内，语义不变（必须带当前 token；`new_token` 可选 ≥24 字符；
  明文只返回一次；轮换后发通知邮件，发信失败不回滚轮换）。

### 3.4 商家后台 HTML（私有扩展 `kiwi-catalog-admin`）

商家注册、登录、连接确认和资料管理页面由私有扩展提供，URL 保持 `/portal/*`
不变。开源核心仅提供页面调用的 `/v1/accounts/*`、
`/v1/merchant-publications/*` 等业务 API，不包含后台页面 HTML、CSS、JS 或
页面路由；唯一的页面路由是匿名只读的公开商家主页 `/m/{merchant_id}`（只
使用公开投影）。部署时需同时安装并启用该扩展；未安装时后台页面路由返回
404，业务 API 与公开主页仍可用。

| 路由 | 页面 |
| --- | --- |
| `/portal` | 商家后台／商品名额入口 |
| `/portal/apply` | 旧链接，显示商家后台／商品名额 |
| `/portal/register` / `/portal/login` | 商家注册（**必填商家名称**，注册即商家）/ 登录 |
| `/portal/reset-password` | 忘记密码（邮箱 → 重置码 → 新密码，成功后回登录页） |
| `/portal/account` | 账号 + 商品名额（已用／总额），不展示 Listings owner-token 配置步骤 |
| `/portal/account/profile` | 基本信息页显示关注店铺的买家人数（匿名汇总，不展示买家身份） |
| `/portal/account/card` | 商家服务地址、访问门禁提示、目录托管的公开主页、外部店铺页链接、连接状态和买家可见的店铺资料（服务地址不是本店主页；公开主页 `/m/{merchant_id}` 由目录托管；外部店铺页来自 `merchant_publications.shop_url`，目录不托管） |

`/portal/publications` 商家页面已移除。`/v1/merchant-publications/*` API 仍保留给现有调用方；日常商品与报价规则由已连接的商家应用维护。

**公开页面边界**：`/portal/*` 仍是登录态商家页或运营页；目录另提供**公开商家
主页** `GET /m/{merchant_id}`（等价别名 `/merchants/{merchant_id}`、
`/merchant/{merchant_id}`），匿名只读，
数据仅来自 `merchant_publications` 的 published + 未过期公开投影和
`commerce_listings` 的 `publication_state='ACTIVE'` 商品。没有外部
`merchant_publications.shop_url` 的商家也有有效主页；页面不展示注册账号、
联系人、凭据、门面密文或分享码。没有可公开内容时返回 404。

`public_home_url` 的基址取 `KIWI_CATALOG_PUBLIC_BASE_URL`（未配置时依次回退
`SHOPPING_PUBLIC_BASE_URL`/hosted 基址/`http://localhost`）。

外部 `shop_url` 仍是选填的商家自有店铺页：商家后台只在该链接存在时提供
「打开店铺页」外链；目录托管主页由 `public_home_url` 单独提供。两者都不使用
服务地址、商家管理后台或分享码 URL 代替。写入侧对 `shop_url` 与公开文本中的
http(s) 链接做与读侧相同的准入；读侧（搜索/详情/公开事件/商家公开资料）对历史行
再兜一层：拒绝 WorkBuddy（`*.workbuddy.host` / `*.workbuddy.cn`）、Kiwi 官网/
目录域、目录/托管基址、`/a2a` 与 well-known Agent 端点，以及路径/查询串/
片段里的 `sharecode`/`share_code`/`share-code`（含有界重复百分号编码与嵌套
URL）——即使旧数据、历史事件 payload 或手工写库绕过写入校验。普通商品/店铺
链接保持兼容。**已签名名片与带 `listing_digest` 的 Listing 不做原地清洗**：
命中分享码时安全隔离（公开读 410 / Listing 公开读隐藏，不改状态），保留原 ETag 与
digest，提示商家用新内容重新发布。

#### 3.4.1 连接授权页的配对码（门户先行、后端分阶段收紧）

会话新店由已登录的本人在 [Catalog 开店授权中心](workbuddy-store-opening.md) 核对申请、确认或撤回。名片授权不授予商品上架或支付权限。

以下说明适用于传统连接。带有开店资料摘要的 WorkBuddy 会话开店申请只在原流程等待可信许可。待授权时不提供门户配对入口，访问该配对详情或提交人工确认会返回 409。参见[新店接入许可](workbuddy-store-opening.md)。

商家应用发起连接时，`POST /v1/enrollments/device` 的响应把一次性
`user_code`（8 位短码，10 分钟有效）交给**发起方工作台**，由商家在自己的
商家应用里读出。`/portal/connect/{enrollment_id}` 页面要求商家手动输入该码：

- **不回显**：`GET /v1/accounts/enrollments/{id}`（会话预览）只返回策略位
  `pairing_required` 与公开预览，**永不返回** `user_code`；页面不预填、不把
  服务端数据写进输入框，授权成功后清空输入。
- **不进 URL/日志**：配对码只从 JSON 请求体读取；查询串里出现
  `user_code`/`pairing_code` 一律 400 拒绝，不静默当作缺省码。页面不把码
  拼进地址或写 `console`，访问日志也不记录请求体。
- **服务端强制校验**：请求里带了配对码就必须匹配（恒定时间比较），错码/
  超长码拒绝且不改 enrollment 状态；是否允许缺省由
  `KIWI_CATALOG_ENROLLMENT_PAIRING_MODE` 决定：
  - `required`（**默认**，审查 P2）：缺码一律 409，绕过前端按钮也拿不到授权；
  - `optional`（过渡期显式配置）：无码仍走「登录会话 + 同源 + 显式确认」，
    仅用于兼容尚未升级的旧授权页/旧浏览器缓存。未设置或拼错一律按 required。
- **保留既有边界**：过期（10 分钟）与授权 grant 过期、账号级
  10 次/15 分钟限流、同源校验、登录会话、反接管（已有 active 绑定时换钥
  拒绝）、重复授权幂等全部不变；另按 enrollment 增加 10 次/15 分钟配对码
  预算，且**失败尝试独立提交计数**，不会因拒绝回滚而无限重试。
- **部署次序**：先发布商家后台扩展（页面开始收集配对码；旧核心对
  「带了就必须对」的校验已兼容）→ 再升级核心（默认 `required`）。若仍有
  未升级的旧授权页，必须**显式**设置
  `KIWI_CATALOG_ENROLLMENT_PAIRING_MODE=optional` 过渡，并在页面升级后尽快
  移除该开关。

### 3.5 `/v1/merchant-publications/*`（M0 商家公开资料，账号会话）

没有部署 Merchant Agent 的注册商家，用**账号会话**（cookie `kiwi_session`，
**不是 owner token**）发布 public-only 的商家/商品声明快照；买家按商品词
公开检索（kiwi 仓 merchant-buddy 第 0 版设计 §4 / M0 工作包 A）。

| 路由 | 语义 |
| --- | --- |
| `POST /v1/merchant-publications` | 保存草稿（`action=draft`，缺省）/ 确认发布（`action=publish`）；必填 `merchant_display_name` + `title`（商品名）；响应回执含 `publication_id`、`version`、`published_at` |
| `GET /v1/merchant-publications/search` | 公开检索（`q`/`category`/`merchant_id`/`limit`/`cursor`）；仅 `published` 且未过期（`expires_at` 为空或在未来）；排序分页沿用 listings 搜索约定；结果恒带 `inquiry_available=false` |
| `GET /v1/merchant-publications/{id}` | 公开详情；匿名仅 published 未过期可见，商家本人（会话归属一致）可见自己的 draft/withdrawn，其余 404 |
| `POST /v1/merchant-publications/{id}/withdraw` | 撤回（终态）；会话归属校验——只能撤回自己 merchant_id 名下的资料 |

- **状态域**：`draft`（私有草稿，不进搜索）→ `published`（公开可搜）→
  `withdrawn`（撤回终态，退出搜索与匿名详情）；`source_kind` 恒为
  `merchant_declared`（商家声明内容，不是 Kiwi 背书）。
- **会话归属**：`merchant_id` 一律取自服务端会话，客户端传值无效；
  按商家限流（env `KIWI_CATALOG_PUBLICATION_RATE_LIMIT_PER_15MIN`，默认
  30/15min，复用 `merchant_application_limits` 表）。
- **public-only 白名单**：公开投影只有白名单字段——注册账户的电话/邮箱/
  凭据绝不出现；写入侧对公开字段做私密字段扫描（明显的邮箱/手机号模式
  fail-closed 拒绝 + 审计 `merchant_publication_private_field_rejected`）。
- **幂等**：同一商家同名商品（`merchant_id` + `lower(title)`，非撤回行）
  重复提交 = 更新既有行（响应 `idempotent=true` + 说明文案，发布动作版本
  递增）；`(merchant_id, lower(title))` 非撤回行部分唯一索引数据层兜底。
- **不生成虚假能力**：公开资料不产出 Agent Card、A2A 端点或实时报价标记
  （`inquiry_available=false`）；第 1 版商家的实时询价走既有 Agent/Listing
  链路与绑定签名、方案额度权限模型。
- **审计**：发布/更新（`merchant_publication_published` / `_republished` /
  `_saved` / `_updated`）、撤回（`merchant_publication_withdrawn`）、私密
  字段拒绝均落 `audit_events` 影子表。

### 3.6 `/v1/me/follows/*`（M4 买家主动订阅，账号会话）

买家**显式关注**商家后，在主动查询时按 `last_seen_at` 水位拉取商家已批准
公开的动态（kiwi 仓 merchant-buddy 第 0 版设计 §4/§2 买家路径 3-5）。
**拉取式订阅**：无邮件/短信/WorkBuddy 消息/A2A 主动消息等任何推送通道；
搜索、浏览、调用专家或发询价都不产生关注行。

| 路由 | 语义 |
| --- | --- |
| `PUT /v1/me/follows/{merchant_id}` | 显式关注（幂等：重复关注不产生重复记录，可更新可选 body 的 `category`/`consent_version`）；首次关注水位从关注时刻起，取消后重新关注水位重置 |
| `DELETE /v1/me/follows/{merchant_id}` | 取消关注（状态置 cancelled，幂等）；取消后不再出现在更新与关注列表里，商家汇总数字随之减一 |
| `GET /v1/me/follows` | 我的活跃关注列表（买家管理面） |
| `POST /v1/me/follows/updates/ack` | 保存收到的事件后，提交 `{"watermarks":{"商家ID":"该组的 last_seen_at"}}`。确认可重试，仅推进当前买家对应关注的水位。 |
| `GET /v1/me/follows/updates` | 仅响应买家主动查询：按各关注的 `last_seen_at` 增量返回公开事件；确认前可以重读；`category` 非空的关注只投递该类目事件 |
| `GET /v1/merchant-publications/stats` | 商家本人匿名汇总（仅本人 merchant_id，取自会话）：活跃关注者**总数** + 各公开资料浏览计数；**不返回任何买家身份**，无关注者列表 |

- **买家身份**：任何已登录账号都可以作为买家；`buyer_subject` 一律取自
  服务端会话（`account:{account_id}` 不透明字符串，不用邮箱等可变/私密
  字段），客户端传值无效；未来可切换 WorkBuddy open_id。
- **事件流**：发布（`product_added`）/更新（仅 FAQ 变化为 `faq_updated`，
  其余为 `product_updated`）/撤回（`publication_withdrawn`）公开资料时由
  服务端生成；version 按 merchant_id 单调递增、created_at 按商家严格递增
  （水位不丢不重的前提）；payload 复用 M0 公开投影白名单——RFQ、内部任务
  状态、未发布草稿一律不进入事件流；`service_notice` 为词表保留（可不绑
  定单个资料，当前无生成点）。
- **匿名汇总原则**：商家只能看到关注者总数与浏览计数，永远拿不到
  buyer_subject / 关注者列表，也没有任何向关注者写消息的 API；浏览计数
  只计非商家本人的公开详情浏览。
- 买家关注列表页不放在商家 portal；Buyer 客户端仍可通过 `/v1/me/follows*`
  API 管理自己的关注与主动拉取更新。
- **限流与审计**：关注/取消按买家限流（env
  `KIWI_CATALOG_FOLLOW_RATE_LIMIT_PER_15MIN`，默认 60/15min，复用
  `merchant_application_limits` 表）；关注/取消操作落 `audit_events`
  （`buyer_followed` / `buyer_unfollowed`，系统审计可见，不出现在任何商家
  侧接口）。

## 4. 安全属性

- 口令：PBKDF2-SHA256（每账号随机盐）；邮箱验证码 console/smtp 双模式；
- session token 随机 + SHA-256 存储；密码/密钥不落明文；
- merchant token Fernet 加密（`token_encrypted`）；旧 `/v1/accounts/me` 响应
  仍可能包含 active token，应按敏感会话保护；新门户不展示或配置该 token。
  admin 列表/审计仅回显 `token_prefix`；
- 注册/登录/申请均限流；`require_merchant_token` 恒时比较（sha256 digest）；
- 连接授权（§3.4.1）：配对码只在设备创建响应交付给发起方，会话预览/页面/
  授权响应与访问日志都不回显它；服务端恒定时间校验，并在 `required` 模式
  拒绝缺码请求。配对码失败尝试独立提交限流计数（拒绝不会回滚预算）；
- 忘记密码：重置码与邮箱验证码同机制（6 位、SHA-256 落库、15 分钟过期）；
  forgot-password 对未知邮箱返回相同 ok 文案防账号枚举；reset-password
  不区分「账号不存在」与「码错误」；改密成功即删除该账号全部
  account_sessions（所有会话失效），并顺带置 email_verified=1
  （能收到码即证明邮箱归属，避免未验证账号重置后仍无法登录的死角）；
- 生产部署需配置 `KIWI_CATALOG_ADMIN_TOKEN` 与
  `KIWI_CATALOG_OWNER_TOKEN_SECRET`（未配置时鉴权一律 fail-closed）；
- admin token：轮换行只存摘要（同商家令牌模型）；轮换后旧值在**所有** admin 端点
  立即失效（含 env 引导值），恢复 = 删行 + 重启（见 §3.3）；
- 买家订阅（§3.6）：`buyer_subject` 为账号稳定标识的不透明字符串（不存
  邮箱）；商家侧接口只输出匿名汇总数字，无任何买家身份/列表/写消息通道。

## 5. 与其它模块的关系

- 新商家 Runtime 由 enrollment、活动绑定和请求签名证明身份；Catalog 的
  `listing_plans`／`merchant_listing_entitlements` 独立决定商品发布额度。
- `kiwi merchant publish` 没有已发布绑定时拒绝发布，不回退 owner token；
  账号商家即使拥有旧 token，也不能用它发布 Listings。
- 无账号存量商家的 Listings owner-token 路径默认关闭，仅迁移期间可显式
  设置 `KIWI_CATALOG_ENABLE_LEGACY_LISTINGS=on`；该开关不对账号商家生效。

### 安全响应与登录预算

`profile` 更新及重复 `token-request` 的响应保留 token 状态/商家元数据，但不回显明文。首次明确签发与已认证 `/me` 明示读取合同保持；后者记录不含原 token 的审计。enrollment 的 `user_code` 只在设备创建响应交给申请方，登录预览不回显，授权仍须申请方提供该码。

`KIWI_CATALOG_LOGIN_RATE_LIMIT_PER_15MIN` 默认为 10；空值、无效数值、0 或负数回退 10，正整数可调整预算。此配置不提供关闭登录/验证码/密码重置安全桶的选项。
