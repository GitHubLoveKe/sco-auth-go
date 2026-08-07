# SCO 认证协议与流程设计

## 1. 协议原则

- 所有受保护操作都绑定 `purpose`、`audience`、证书 credential、POTP context、session 和具体请求上下文。
- challenge 由服务端生成，值使用 CSPRNG，成功验证后只能消费一次。
- 在协议语义中，request challenge 即一次性 `nonce`；nonce 负责防重放，POTP 的 `time_step/有效期` 负责时间窗口，两者不可互相替代。
- 签名使用标准 HTTP Message Signatures（RFC 9421）语义；SCO 只定义覆盖字段和策略，不自定义密码学算法。
- 时间戳只用于缩短有效期，不能替代随机 challenge。
- API 返回中不包含私钥、session 原文以外的长期秘密或用户 OTP seed；POTP seed 只在强认证后的显式 provision 响应中一次性提供。
- 认证成功不等于授权成功；SCO 输出认证上下文，最终资源权限由网关、业务服务或独立授权层决定。

## 2. 编码和标识

| 项目 | 规则 |
| --- | --- |
| 协议版本 | `SCO/1`；不兼容变更升级主版本 |
| `kid` | 服务端分配的 opaque certificate/credential ID；同时保存证书公钥 thumbprint |
| `sid` | 服务端 session 标识，不作为 bearer secret |
| `challenge_id` | 不透明、不可猜测的标识，不能用自增或可推导序列 |
| challenge value | 至少 16 字节，推荐 32 字节，使用 base64url 无 padding 传输 |
| POTP token | 由 POTP context 和 challenge 计算的固定长度字符串；默认 base64url 32 字符或 base32 32 字符 |
| 签名和摘要 | base64url 无 padding；正文摘要使用 SHA-256，格式由 HTTP Message Signatures profile 统一定义 |
| 时间 | API 使用 RFC 3339 UTC；签名参数使用明确的 Unix 秒或毫秒，版本内固定一种 |
| 字符串 | 方法大写；authority、path、query 和 header 按 profile 规范化；拒绝歧义编码和重复安全头 |

## 3. HTTP 签名 Profile

首版使用 RFC 9421 HTTP Message Signatures，避免自定义 canonicalization。SCO profile 至少覆盖以下组件：

- `@method`
- `@authority`
- `@path`
- `@query`
- `content-digest`（有 body 时必须存在；无 body 时使用约定的空内容摘要）
- `sco-challenge-id`
- `sco-challenge`
- `sco-audience`
- `sco-potp-context`
- `sco-potp` 或其摘要
- `sco-time-step`

签名参数至少包含：

- `created`：签名创建时间。
- `expires`：不超过 challenge 或 session 允许的有效期。
- `keyid`：当前 `kid`。
- `alg`：allowlist 中的算法。

服务端必须基于实际接收到的 HTTP 请求重新计算 covered components，不能直接信任客户端提交的“规范化字符串”。以下情况直接拒绝：

- 方法、authority、路径或 query 在代理链上存在无法解释的改写。
- `Content-Digest` 与实际 body 不一致。
- 同一安全 header 出现多个值且 profile 未定义合并规则。
- 签名算法不在租户或服务策略 allowlist 中。
- `created`、`expires`、challenge TTL 或服务器时钟容差任一项超限。

## 4. Challenge 设计

### 4.1 Challenge 字段

服务端内部记录至少包含：

```text
challenge_id
value_hash
purpose              login | request | step-up | key-rotation | potp-provision
tenant_id
subject_id           optional for anonymous login challenge
sid                  optional for pre-session challenge
kid                  optional, required for bound request challenge
token_context_id     required for request POTP challenge
audience
method
authority
path
query_hash
content_digest
time_step
issued_at
expires_at
status               issued | consumed | expired | revoked
```

服务端只需要保存 `value_hash`，不必持久化明文 challenge value。challenge 发放要按 IP、subject hint、tenant、session 和设备维度限流，防止通过 challenge endpoint 放大资源消耗。

### 4.2 原子消费

验证流程必须满足：

1. 先解析和验证签名格式，避免无效请求任意消耗 challenge。
2. 验证 session、credential、上下文和签名。
3. 以 `challenge_id + session/kid` 为条件原子地把状态从 `issued` 改为 `consumed`。
4. 并发请求只有一个成功；其他请求返回 `SCO-1104`。
5. 过期 challenge 不恢复、不复用、不延长。

Redis 可使用 Lua/事务或等价的 compare-and-delete 语义；不能使用先 `GET` 再 `DEL` 的非原子组合。

### 4.3 为什么不用雪花 ID

雪花 ID 可以用于数据库主键或日志排序，但其时间、节点和序列通常可推测，不能提供安全随机性。SCO 将“唯一标识”和“不可预测秘密”分开：`challenge_id` 便于索引，value 负责抗猜测，二者都不使用自增序列作为安全依据。

## 5. 服务发现

`GET /.well-known/sco` 返回公开能力和策略摘要，例如：

```json
{
  "protocol": "SCO/1",
  "issuer": "https://auth.example.com",
  "challenge_endpoint": "/v1/auth/challenges",
  "login_endpoint": "/v1/auth/login",
  "supported_algorithms": ["ed25519", "p256"],
  "transport": {"https_required": true, "mtls": "optional"},
  "challenge_ttl_seconds": 45,
  "policy_version": "2026-01"
}
```

发现文档不能包含账号是否存在、内部地址、密钥材料或可绕过策略的开关。客户端应拒绝未知的必需协议版本和不在本地安全 allowlist 中的算法。

## 6. 登录流程

### 6.1 首次登录和已有 credential

```text
Client SDK                 SCO Auth                 Identity Provider / Store
    |                          |                              |
    |-- GET discovery -------->|                              |
    |-- POST login challenge ->|                              |
    |<-- challenge ------------|                              |
    |                          |                              |
    |  sign(login context,     |                              |
    |      certificate, kid)   |                              |
    |-- POST login ------------>|                              |
    |                          |-- verify password/IdP ------->|
    |                          |<-- credential decision --------|
    |                          |-- atomically create session ->|
    |<-- opaque session + level-|                              |
```

登录请求在 TLS 内传送账号凭据，并携带：

- `kid`、证书/CSR 或 credential 引用、签名算法和公钥 thumbprint。
- `challenge_id`、challenge value 和登录 purpose。
- 覆盖账号标识、tenant、audience 和登录上下文的签名。
- 密码或外部 IdP 的一次性授权结果；不写入日志，不通过 query 传递。

服务端处理规则：

1. 验证 challenge 的 purpose、tenant、audience 和 TTL。
2. 验证证书链/用途、证书公钥、算法和签名。
3. 对已有 credential，要求 `kid + thumbprint` 与登记记录匹配且状态为 active。
4. 对新 credential，不因“验签成功”自动授予永久信任；进入显式 enrollment 策略，可要求 OTP、管理员批准或外部 IdP 强认证。
5. 账号密码失败、credential 不存在和签名失败对不可信调用方尽量返回统一错误，避免账号枚举。
6. 所有成功登录都创建新的 session，并使符合策略的旧 session 失效或保留。

### 6.2 登录响应

登录成功后，服务端按策略创建或恢复一个 POTP context，首选用 CSPRNG 生成并由 KMS 保护 seed（也可使用 KMS/HSM 派生），再在强认证的安全通道中执行一次性 provision。响应只返回：

- 一次性 session token（通过安全 cookie 或 TLS 响应体返回）。
- `sid`、`kid`、subject 的非敏感标识和认证级别。
- idle/absolute 过期时间、策略版本和 request ID。
- POTP seed 只在明确的首次 provision 响应中返回；普通登录和刷新不重复返回。
- 如果需要用户二次 step-up，只返回要求和后续流程地址，不返回用户 OTP seed。

浏览器默认使用 `Secure; HttpOnly; SameSite=Lax/Strict` cookie，并根据跨站业务配置 CSRF token；原生和服务 SDK 使用受保护的 opaque bearer 存储。session token 不放入 localStorage、URL 或普通日志。

## 7. 受保护请求流程

### 7.1 标准两步流程

SDK 将 challenge 往返隐藏在请求抽象中：

```text
Client                     Gateway / API                 SCO Auth
  |                              |                          |
  |-- POST challenge (context) ----------------------------->|
  |<----------------------------- challenge ----------------|
  |                                                          |
  |-- API request + session + HTTP signature ---------------->
  |                              |-- verify subrequest ----->|
  |                              |<-- allow + identity ------|
  |<----------------------------- downstream response -------|
```

`POST /v1/auth/challenges` 的 request context 至少包含：

```json
{
  "purpose": "request",
  "audience": "orders-api",
  "token_context_id": "ptc_123",
  "method": "POST",
  "authority": "api.example.com",
  "path": "/v1/orders",
  "query_hash": "...",
  "content_digest": "sha-256=:...:"
}
```

已有 session 的 challenge/nonce 请求通过 Authorization cookie/header 认证，并绑定当前证书 `kid` 和 `token_context_id`。服务端返回 `challenge_id`、value、`time_step`、过期时间和 POTP/签名 profile。客户端使用对应 seed、nonce 和 time window 计算固定长度 POTP token，再对完全相同的请求上下文和 token 摘要进行证书私钥签名。

### 7.2 网关验证顺序

1. 确定真实请求元数据和配置的 `audience`；`resource/action` 由外部授权层使用，不作为 SCO 身份判断的来源。
2. 删除并拒绝客户端自行设置的内部身份头。
3. 验证 TLS/mTLS 状态和可信代理链。
4. 解析 session token，检查 hash、状态、idle/absolute expiry、版本和绑定关系。
5. 查找证书 credential，检查链、状态、算法、thumbprint 和可选 mTLS 绑定。
6. 查找 POTP context，检查 generation、状态、session/certificate 绑定和 token policy。
7. 验证 RFC 9421 证书私钥签名和时间参数。
8. 按 context 和允许的 time window 重算 POTP token，constant-time 比较后原子消费 nonce/challenge，并更新 context 请求计数。
9. 根据时间/请求数策略附带 `recommended/required` rotation 通知。
10. 根据认证策略必要时要求独立用户 OTP step-up，并输出最小认证上下文。
11. 由网关/业务服务/独立授权层完成资源授权，再记录完整审计关联。

签名校验失败不应泄露“session 存在但 key 不匹配”等内部状态。对外返回稳定业务码，对内审计记录细分原因。

### 7.3 性能模式

首版采用每请求 challenge + POTP + 证书签名，优先保证语义清晰。后续可以增加以下优化，但不能改变安全约束：

- SDK 预取多个仅绑定到同一 session/kid/token context/audience 的 challenge。
- 对不需要 body 的幂等请求使用短期 challenge lease。
- 使用短期 access token 降低 session 查询，但仍需证书签名、POTP proof 和明确的撤销传播上限。

任何缓存都不能让同一个一次性 challenge 通过两次，也不能按 URL 单独缓存认证成功结果。

## 8. Session 刷新、注销和撤销

### 8.1 Refresh

- refresh 必须携带当前 session、有效证书签名和 POTP proof；低风险例外必须由显式 policy 声明。
- 服务端原子轮换 token，旧 token 进入 reuse detection 状态。
- 只能在 absolute expiry 前刷新，不能通过无限滑动绕过最长生命周期。
- 权限、设备或密钥状态发生变化时，refresh 重新计算认证级别和策略。

### 8.2 Logout

`POST /v1/auth/logout` 默认撤销当前 session；管理员或用户主动执行“全部设备注销”时，撤销 subject 下所有 session。注销接口即使重复调用也应幂等返回。

### 8.3 Credential 撤销

撤销 credential 后：

- 新 challenge 不再向其发放。
- 关联 session 立即标记 revoked 或在约定传播时间内失效。
- 正在使用的 challenge 必须不能绕过 credential 状态检查。
- 记录原因、操作者和审计事件；恢复只能走重新 enrollment，不能直接把 revoked 状态改回 active。

## 9. Credential enrollment 和轮换

### 9.1 Enrollment

1. 通过密码、外部 IdP、管理员或恢复流程完成 primary authentication。
2. 客户端生成新密钥并提交 CSR/证书元数据和公钥 thumbprint；私钥不上传。
3. 服务端创建 `pending` credential，发出绑定 challenge，并按策略调用 CAM 签发证书。
4. 客户端用新证书对应私钥完成 proof-of-possession；必要时由当前 credential 再签一次确认。
5. 策略检查通过后原子切换为 `active`，创建审计事件。
6. 服务端创建新的 POTP context，首选生成随机 seed 并用 KMS 保护，再在安全 provision 流程中交给客户端。

### 9.2 Rotation

- 旧证书私钥签署 rotation intent，新证书私钥签署 proof-of-possession。
- 新旧证书和 POTP context 的重叠时间应短且有明确上限；默认不超过数分钟，不以“1~2 个周期”作为无界规则。
- 同一 session 内的并发轮换使用版本号或状态机防止覆盖。
- 旧证书失效后不能继续刷新旧 session/context；客户端丢失旧 key 时进入恢复流程。

## 10. POTP 和用户二次 OTP 流程

### 10.1 POTP provision

- 首选服务端使用 CSPRNG 独立生成 seed，并用 KMS envelope encryption 保护；若需要确定性重算，再用 KMS/HSM master、证书 thumbprint、随机 salt 和 `token_context_id` 通过 HKDF/HMAC 派生。
- 公钥 hash 和 salt 只承担上下文隔离；不能使用 `hash(public_key_hash || salt)` 作为唯一 seed 来源。
- seed 在强认证后的端到端 HTTPS/mTLS 通道中一次性 provision；客户端写入平台安全存储，普通登录、刷新和 API 响应不重复返回。
- 如果 TLS 在不可信网关终止，改用客户端到 SCO 的端到端 TLS 或独立 HPKE 封装；不复用证书签名 key 作为加密 key。
- 服务端保存 context metadata、KMS key version 和必要的加密/派生引用，不把 seed 明文放进 Session。

### 10.2 POTP request proof

- 服务端为具体请求签发 challenge；客户端根据 `seed + challenge + request context` 计算固定长度 POTP token。
- token 默认使用 HMAC-SHA-256 结果编码为 base64url/base32，最低熵 128 bit；详细长度和编码见 [POTP 动态令牌设计](06-potp-dynamic-token-profile.md)。
- 客户端同时使用证书私钥签署请求和 POTP token 摘要；服务端两者都验证通过后才原子消费 challenge。
- POTP context、证书 credential 和 Session 独立管理；撤销任一项都能阻断请求。

### 10.3 用户二次 OTP

- 用户 factor 使用独立 seed、factor ID、generation、失败计数和撤销状态，不能复用 POTP seed。
- 首版建议 RFC 6238 TOTP，周期 30 秒、SHA-256、最多一个时间窗口偏差；若使用长字符串 user-potp，必须另行定义 profile。
- 服务端按 factor 原子记录已接受 timestep/response，拒绝重复使用。
- 成功验证后签发绑定 `sid + purpose + resource + expires_at` 的一次性 step-up token，不永久改变 Session 的认证级别。
- 失败次数、锁定、恢复码和管理员解锁都必须可审计。

### 10.4 Rotation

POTP context 轮换在新 context 首次成功使用后撤销旧 context；用户 OTP seed 只在明确的短暂迁移窗口内 overlap。两种轮换都不能修改证书签名 key，也不能把旧 Session 无限延长。

## 11. 重试、并发和异常

| 场景 | SDK 行为 | 服务端行为 |
| --- | --- | --- |
| challenge 获取超时 | 安全地重新获取 | 原 challenge 到期后自然失效 |
| 签名请求网络超时 | 不自动重放非幂等请求；允许调用方查询结果或使用 idempotency key | 已消费 challenge 不恢复 |
| 收到 challenge replay | 丢弃本地 challenge，重新获取并记录事件 | 原子拒绝并增加风险计数 |
| session 过期 | 进入 refresh/login 状态机 | 返回 401 和稳定业务码 |
| 认证服务不可用 | 受保护请求 fail-closed | 返回可重试的 503，不泄露后端细节 |
| 客户端时钟偏差 | 使用服务端 `server_time` 校准；超过阈值提示 | 记录 clock skew，拒绝超窗签名 |
| 下游 5xx | 仅对幂等请求或带 idempotency key 的请求重试 | challenge 仍只消费一次 |

## 12. mTLS 与应用签名组合

- mTLS 在连接层证明客户端拥有 client certificate，并提供加密和设备/工作负载通道身份。
- 证书对应私钥在应用层签名中绑定具体 HTTP 请求，POTP 则提供另一套动态 proof，解决连接复用、代理转发和请求重放问题。
- 两者同时启用时，session 只保存证书/context 引用和生命周期状态；证书变更需要重新绑定或执行明确的轮换流程。
- TLS 在网关终止时，网关必须通过受认证的内部链路传递验证后的证书属性；不能让客户端直接伪造 `X-Client-Cert`。
- 客户端证书需有 `clientAuth` EKU、受信 CA、有效期和撤销策略；短期证书优于长期静态证书。

## 13. HTTP 开发模式

HTTP 只允许满足全部条件的本地开发场景：loopback 地址、非生产配置、测试账号、无真实密码/seed/生产 token。SDK 默认对非 loopback HTTP 拒绝连接，并在日志中明确标记开发降级。任何部署到共享网络、容器网络或测试环境外部入口的场景都必须使用 HTTPS。
