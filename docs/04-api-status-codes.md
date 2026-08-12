# SCO API、网关契约与状态码

## 1. API 通用约定

### 1.1 地址和媒体类型

- 公共控制面前缀：`/v1/auth`。
- 内部网关验证前缀：`/internal/v1/auth`，只能从受信服务网络访问。
- 发现文档：`/.well-known/sco`。
- 请求和响应默认使用 `application/json`；二进制公钥/证书使用明确的 base64 或 PEM 字段。
- 所有时间使用 UTC；所有接口返回 `request_id`。
- 需要幂等的状态变更接口支持 `Idempotency-Key`，服务端按 tenant、调用方和 key 保存结果一段有限时间。

### 1.2 认证头

公共 API 按客户端类型使用且只使用一种 session credential：浏览器由同源 Gateway/BFF 设置 `__Host-`、`Secure; HttpOnly; SameSite` cookie，原生/服务 SDK 使用 Authorization bearer。同时出现 cookie 和 bearer 返回 `SCO-1007 ambiguous_request`。两者都不能替代 route 所需的应用签名和 POTP。

```text
Cookie: __Host-sco_session=<opaque-session-token>
Authorization: Bearer <opaque-session-token>
SCO-Auth-Profile: <server-selected-profile>
SCO-Auth-Policy-Version: <server-selected-version>
SCO-Key-Id: <kid>
SCO-Audience: <audience>
SCO-POTP-Context: <potp-context-id>
SCO-POTP: <fixed-length-dynamic-token>
SCO-Challenge-Id: <challenge-id>
SCO-Time-Step: <time-step>
SCO-Challenge: <base64url-value>
Signature-Input: ...
Signature: ...
Content-Digest: sha-256=:...:
X-Request-Id: <caller-request-id>
```

`SCO-Auth-Profile` 和 `SCO-Auth-Policy-Version` 只是 challenge 中服务端决定值的签名回显，不能由客户端选择 route policy。生产接口不得接受 query 中的 session token、POTP 或签名。客户端可以发送 `X-Request-Id` 作为关联 ID，但服务端必须校验长度/字符集，必要时重新生成，不能将其作为认证依据。认证头和 cookie 中的秘密必须进入日志脱敏清单。

### 1.3 成功和错误 envelope

成功响应至少包含 `request_id`；有 session 或策略变化时附带过期时间和 `auth_policy_version`。错误响应统一为：

```json
{
  "error": {
    "code": "SCO-1103",
    "type": "challenge_expired",
    "message": "authentication challenge is expired",
    "retryable": true,
    "request_id": "req_01...",
    "details": {}
  }
}
```

规则：

- `code` 是稳定契约，SDK 按 code 分支，不按 message 分支。
- `message` 面向调用方，不能包含密码、seed、token、内部堆栈或账号存在性信息。
- `details` 只返回客户端确实需要修复请求的字段；安全敏感的失败原因只进审计。
- `retryable=true` 不代表可以原样重放请求；SDK 仍需根据幂等性重新获取 challenge。
- 认证挑战失败通常使用 `401`；已经认证但无权限使用 `403`；依赖故障使用 `503`/`504`。

## 2. Route profile 与公共接口

静态前端资源（例如 `js`、`css`、`wasm`、`png`、字体）使用 `public-static`，不要求 session、签名或 POTP，并可以按缓存策略公开缓存。受保护的 `/api/**`、`/auth/**`、`/iam/**` 默认使用 `request-protected`；challenge 发放、initial enrollment、登录、新 session seed 下发和恢复使用专门 bootstrap profile。低风险 `signed-only` 只能由服务端 policy 显式配置，客户端不能通过缺少 POTP 头部自行降级。

| 方法 | 路径 | 作用 | 认证 |
| --- | --- | --- | --- |
| GET | `/.well-known/sco` | 获取版本、算法、传输和 endpoint 能力 | 无，但必须通过可信 TLS issuer |
| POST | `/v1/auth/challenges` | 创建 login/request/POTP/step-up/rotation/seed-confirm challenge | 匿名 bootstrap 或 session + `challenge-issue` |
| POST | `/v1/auth/enrollment-transactions` | 以 primary identity/invite/admin approval 创建首次 credential enrollment transaction | `initial-enrollment` |
| POST | `/v1/auth/enrollment-transactions/{id}/confirm` | 用新 P-256 key PoP 激活首个 application credential | enrollment transaction + new key proof |
| POST | `/v1/auth/login` | 使用 primary identity、P-256 proof 登录并创建 session/context | `login-bootstrap` |
| POST | `/v1/auth/sessions/refresh` | 轮换并刷新 session | 当前 session + P-256 signature + POTP proof |
| GET | `/v1/auth/sessions/current` | 查询当前 session 的非敏感状态 | session + P-256 signature + POTP proof |
| POST | `/v1/auth/logout` | 注销当前或指定允许范围的 session | 当前 session；幂等 |
| POST | `/v1/auth/credentials/enroll` | 创建 pending application credential；mTLS profile 可同时申请 CAM 证书 | 强认证/管理员策略 |
| POST | `/v1/auth/credentials/{kid}/confirm` | 完成新 key 的 proof-of-possession | 新 key proof + 原 credential/step-up |
| POST | `/v1/auth/credentials/{kid}/rotate` | 发起或确认 key 轮换 | 原 key + 新 key |
| POST | `/v1/auth/credentials/{kid}/revoke` | 撤销 credential | 当前强认证/管理员 |
| POST | `/v1/auth/user-potp/enroll` | 创建独立 `UserPotpFactor` 和一次性 enrollment secret | 强认证 |
| POST | `/v1/auth/step-up/verify` | 验证独立 user-POTP 并签发动作级 step-up token | session + user challenge |
| POST | `/v1/auth/potp/confirm` | 用 pending seed + P-256 proof 激活 login/rotation context；不返回 seed | session + `seed-confirm` challenge |
| POST | `/v1/auth/potp/rotate` | 创建新 POTP generation 并在该 transaction 响应中返回新 seed | current request proof + user-POTP（按策略） |
| POST | `/v1/auth/recovery-transactions` | 以 recovery code、外部 IdP 或管理员批准创建恢复 transaction | `login-bootstrap` + recovery policy |
| POST | `/v1/auth/recovery-transactions/{id}/confirm` | 撤销旧材料并登记新 credential/factor | recovery transaction + new proof |
| POST | `/internal/v1/auth/verify` | 网关验证请求并返回 authenticated/step-up/deny | 内部 mTLS/服务身份 |
| POST | `/internal/v1/auth/introspect` | 受控查询 session/credential 状态 | 内部 mTLS/服务身份 |

接口的字段、状态和安全要求要在首版实现前生成 OpenAPI；本文是语义设计，不替代机器可读规范。

涉及 mTLS 的 CSR、请求码、SCO-CAM 签发和 activation 语义见 [传输模式、客户端证书与代理边界](07-transport-certificate-proxy.md) 和 [CAM 与网关认证流水线](08-cam-gateway-auth-pipeline.md)。

## 3. 关键接口语义

### 3.1 `POST /v1/auth/challenges`

请求必须声明 purpose 和目标上下文。`request` purpose 至少包含 method、authority、path、RFC 9421 `@query` component、`potp_context_id` 和 RFC 9530 `Content-Digest`；服务端不能让客户端先拿到一个“对所有请求通用”的 challenge。

`purpose=login|initial-enrollment` 不要求 session，但必须泛化响应并限流。`purpose=request|step-up|key-rotation|seed-confirm` 使用 `challenge-issue`：要求有效 session，浏览器再校验 CSRF token 和 Origin；它不要求尚未签发的目标 challenge/POTP。服务端根据 route 决定 profile、audience 和 auth policy version。

响应包含：

```json
{
  "request_id": "req_01...",
  "challenge_id": "ch_01...",
  "challenge": "base64url...",
  "purpose": "request",
  "audience": "orders-api",
  "authentication_profile": "request-protected",
  "auth_policy_version": "auth-policy-42",
  "expires_at": "2026-08-07T12:00:45Z",
  "server_time": "2026-08-07T12:00:00Z",
  "time_step": 58765440,
  "signature_profile": {
    "name": "sco-http-rfc9421-p256-1",
    "algorithm": "ecdsa-p256-sha256",
    "signature_encoding": "p1363-raw-64",
    "covered_components": ["@method", "@authority", "@path", "@query", "content-digest", "content-type", "content-encoding", "sco-auth-profile", "sco-auth-policy-version", "sco-key-id", "sco-audience", "sco-potp-context", "sco-challenge-id", "sco-challenge", "sco-time-step", "sco-potp"]
  },
  "potp_profile": "SCO-POTP-OCRA/1"
}
```

挑战接口应按 purpose、subject、IP 和 audience 限流。对匿名 login challenge 不返回账号存在性信息。

### 3.2 Initial Credential Enrollment

`POST /v1/auth/enrollment-transactions` 先验证 primary identity，并按策略要求 invite code、管理员批准或 recovery/user-POTP；返回短 TTL 的 `enrollment_transaction_id` 和新 key challenge。`POST .../{id}/confirm` 提交 P-256 public JWK/SPKI thumbprint 和新私钥 PoP。服务端信任来自 enrollment transaction，而不是新 key 的自签名；transaction 成功后原子消费。

native/service 的 mTLS CSR 是该 transaction 的可选第二 credential，CAM 签发后与独立 application signing credential 绑定。所有重试必须使用同一 `Idempotency-Key + public-key/CSR thumbprint`。

### 3.3 `POST /v1/auth/login`

请求需要包含：

- `tenant` 或可验证的 issuer context。
- 用户名/账号标识和 primary identity 结果，或外部 `IdentityProvider` 的一次性断言。
- 已登记 P-256 credential 的 `kid` 和公钥 thumbprint；native/service mTLS 证书按 profile 另行提供。
- login challenge 及 RFC 9421 签名。
- `login_transaction_id` 和 `Idempotency-Key`。

每个成功 login transaction 都创建新 session 和独立 POTP context。响应包含 `sid`、认证级别、过期信息和 `potp_provision`（`potp_context_id`、generation、seed version、pending seed、provision ID、confirm endpoint/expiry）；浏览器通过同源 Gateway/BFF 设置 HttpOnly cookie，native/service 通过受保护响应体接收 opaque token。响应必须 `no-store`。pending TTL 内同一 transaction 的安全重试返回同一结果；refresh、普通 API、已有 session re-auth 和 confirm 不返回 seed。

v1 将受控 TLS termination Gateway 纳入 seed 信任边界，要求不缓存、不记录且内部使用 mTLS；不信任 Gateway 的部署必须让 seed 响应 TLS passthrough/直通 SCO。HPKE 不复用 signing key，只有定义独立 recipient-key profile 后才能启用。

### 3.4 `POST /v1/auth/potp/confirm`

confirm 使用 `purpose=seed-confirm` challenge、session、pending seed OCRA response 和 P-256 signature，服务端只从 session 派生 context/version，成功后原子置 active；响应不返回 seed。超时或未知结果使 pending session/context 到期撤销，客户端重新 login，不补发旧 seed。

### 3.5 `POST /v1/auth/sessions/refresh`

refresh 要求当前 session 未过 absolute expiry，且使用 active P-256 application credential 和 POTP context 完成 route 要求的 proof。响应轮换 cookie/token 并使旧 token 进入 reuse detection，不重复下发 seed。客户端收到网络超时后不能假设旧 token 仍有效，应调用受控的 session 状态查询或重新登录。

### 3.6 `POST /internal/v1/auth/verify`

这是网关与 SCO 之间的最小验证契约。内部请求由网关生成，至少包含：

```json
{
  "request_id": "req_01...",
  "route": {
    "authentication_profile": "request-protected",
    "auth_policy_version": "auth-policy-42",
    "audience": "orders-api",
    "resource": "orders",
    "action": "create"
  },
  "http_request": {
    "method": "POST",
    "scheme": "https",
    "authority": "api.example.com",
    "path": "/v1/orders",
    "query_component": "?status=open",
    "content_digest": "sha-256=:...:",
    "content_type": "application/json",
    "content_encoding": "identity"
  },
  "forwarded_auth": {
    "session_credential_source": "cookie",
    "session_token": "cookie-or-bearer-value",
    "signature_input": "...",
    "signature": "...",
    "key_id": "...",
    "potp_context_id": "ptc_123",
    "potp_generation": 3,
    "seed_version": 3,
    "potp": "...",
    "challenge_id": "...",
    "challenge": "...",
    "time_step": 58765440
  },
  "transport": {
    "tls": true,
    "mtls_verified": false,
    "client_certificate_thumbprint": null,
    "client_certificate_spki_thumbprint": null,
    "client_certificate_serial": null,
    "trust_bundle_version": "tb-client-42",
    "revocation_version": "rv-client-99"
  },
  "gateway_attestation": {
    "gateway_id": "gw_01",
    "original_request_hash": "sha-256=:...:",
    "signature": "..."
  }
}
```

内部响应：

```json
{
  "request_id": "req_01...",
  "authentication": "valid",
  "subject": {"id": "sub_123", "tenant_id": "tenant_a"},
  "session": {"id": "sid_123", "auth_level": "p256+potp+primary-auth"},
  "potp_context": {"id": "ptc_123", "generation": 3},
  "claims": {"subject_type": "user"},
  "auth_policy_version": "auth-policy-42",
  "expires_at": "2026-08-07T12:30:00Z"
}
```

`resource/action` 可以由网关同时传给外部授权层，但 SCO 不据此维护业务权限。Gateway 必须同时使用内部 mTLS 和 signed `gateway_attestation` 绑定 rewrite 前请求；v1 不省略 envelope signature，也不只传“客户端已验签”布尔值。SCO 根据服务端 session 派生 credential/context/version，重建 RFC 9421 signature base 并执行最终验签。`claims` 只包含最小认证上下文，不返回业务角色作为授权结论。内部接口不能暴露为普通公网 endpoint。

### 3.7 `POST /v1/auth/step-up/verify`

请求包含当前 session、user-POTP challenge、独立 factor response、`purpose`、资源和动作。成功后返回：

```json
{
  "step_up_token": "opaque-one-time-value",
  "purpose": "credential.rotate",
  "resource": "credential:kid_123",
  "expires_at": "2026-08-07T12:02:00Z"
}
```

step-up token 只能使用一次，必须与当前 `sid`、subject、资源、动作和 expiry 匹配，不能作为普通 bearer session 使用。长字符串由认证器/SDK 生成，不把它当作用户需要长期记忆的密码。

### 3.8 Recovery Transactions

`POST /v1/auth/recovery-transactions` 通过一次性 recovery code、外部 IdP 强认证或管理员批准建立短 TTL transaction；对匿名调用方使用泛化响应。confirm 请求必须提交新 P-256 key PoP，必要时提交新 user-POTP factor enrollment。成功后先撤销丢失 credential、session/context/factor，再激活新材料并产生高优先级审计/通知。旧私钥、旧 seed 和旧 recovery code永不返回。

## 4. 网关集成契约

### 4.1 Nginx `auth_request`

- 认证子请求使用内部 mTLS 或本机受保护 socket。
- 子请求需要把 rewrite 前 RFC 9421 method/authority/path/query component、route profile/audience/policy version 和实际 RFC 9530 content digest 传给 SCO。
- `auth_request` 默认不转发完整 content；边缘必须严格解析唯一 `sha-256` `Content-Digest`，对 transfer framing 去除后、Content-Encoding 解码前的 message content bytes 验证，并签名 `Content-Type`/`Content-Encoding`。无法验证则拒绝。
- Gateway 只做请求捕获和 TLS/mTLS 预检；SCO 使用完整 forwarded signature fields 做最终 P-256/OCRA 验证。
- SCO 返回 `2xx` 才表示认证通过；`401` 透传 `WWW-Authenticate`，`403` 仅表示认证策略/step-up 拒绝。业务授权由后续网关/业务授权层单独决定；其他认证错误按 fail-closed 处理。
- 成功响应头只允许白名单字段复制到下游，且先清理客户端同名头。

### 4.2 APISIX 外部认证/插件

- 插件读取路由声明的 audience/resource/action，不从客户端 header 取得授权目标。
- 插件调用 `/internal/v1/auth/verify`，通过内部 mTLS + signed envelope 传递真实请求 components、完整客户端 signature fields 和可信 mTLS 信息。
- 不缓存一次性 challenge 的消费结果；如缓存 session 基础状态，必须设置短 TTL、撤销传播上限和高风险路由例外。
- 插件超时或 SCO 不可用时，受保护路由返回 `503` 或 `401`，不能静默放行。

### 4.3 下游身份头

建议仅注入以下白名单头，具体以路由配置为准：

```text
X-SCO-Subject-Id
X-SCO-Tenant-Id
X-SCO-Session-Id
X-SCO-Key-Id
X-SCO-Auth-Level
X-SCO-Auth-Policy-Version
X-SCO-Request-Id
```

下游服务必须只信任来自指定网关的这些头；直连下游时应剥离它们。不要把 roles、原始证书、签名或 token 透传给所有服务。

## 5. HTTP 状态与业务码

业务码稳定、可枚举、与 HTTP 状态组合使用。下面是首版建议清单；新增 code 只能追加，不能复用已有语义。

### 5.1 请求和协议错误 `SCO-10xx`

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-1000` | 400 | `invalid_request` | JSON、字段或请求结构错误 | 否 |
| `SCO-1001` | 400 | `missing_parameter` | 缺少必需字段或 header | 否 |
| `SCO-1002` | 400 | `invalid_parameter` | 字段格式、长度或枚举值非法 | 否 |
| `SCO-1003` | 415 | `unsupported_media_type` | Content-Type 不支持 | 否 |
| `SCO-1004` | 422 | `body_digest_mismatch` | body 与 Content-Digest 不一致 | 否 |
| `SCO-1005` | 400 | `unsupported_version` | 协议版本不支持 | 否 |
| `SCO-1006` | 400 | `unsupported_algorithm` | 算法不在 allowlist | 否 |
| `SCO-1007` | 400 | `ambiguous_request` | 重复头、路径编码或代理语义不明确 | 否 |
| `SCO-1008` | 400 | `invalid_audience` | audience 与路由/租户不匹配 | 否 |

### 5.2 Challenge 和签名错误 `SCO-11xx`

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-1100` | 401 | `challenge_required` | 缺少 challenge proof | 是，先获取 challenge |
| `SCO-1101` | 401 | `challenge_not_found` | challenge ID 不存在或已清理 | 是，重新获取 |
| `SCO-1102` | 401 | `challenge_invalid` | value、purpose 或绑定字段错误 | 是，重新获取 |
| `SCO-1103` | 401 | `challenge_expired` | 超过 TTL 或签名 expires | 是，重新获取 |
| `SCO-1104` | 401 | `challenge_replayed` | challenge 已被消费 | 是，但不能原样重放 |
| `SCO-1105` | 401 | `signature_missing` | 缺少签名字段 | 否/需修复客户端 |
| `SCO-1106` | 401 | `signature_invalid` | 验签失败 | 否 |
| `SCO-1107` | 401 | `signature_context_mismatch` | method/path/body/audience 不一致 | 否 |
| `SCO-1108` | 401 | `signature_expired` | 签名时间参数超窗 | 是，校准时钟后重签 |
| `SCO-1109` | 401 | `key_not_acceptable` | key ID、算法或公钥不符合策略 | 否 |
| `SCO-1110` | 401 | `potp_required` | 缺少请求级 POTP 动态 token | 是，先获取 POTP challenge |
| `SCO-1111` | 401 | `potp_invalid` | POTP 计算值、编码或绑定上下文错误 | 否，重新计算 |
| `SCO-1112` | 401 | `potp_context_invalid` | context 不存在、过期、撤销或与 credential/session 不匹配 | 否，rotate 或重新登录 |
| `SCO-1113` | 401 | `potp_replayed` | POTP 对应 challenge/context 已消费 | 是，但不能原样重放 |
| `SCO-1114` | 400 | `potp_format_invalid` | 长度、字符集或最低熵 profile 不符合 | 否 |
| `SCO-1115` | 401 | `potp_time_window_expired` | OCRA time step 或 challenge 有效期超限 | 是，获取新 challenge 后重算 |

### 5.3 Session 错误 `SCO-12xx`

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-1200` | 401 | `session_required` | 缺少 session token | 否/需登录 |
| `SCO-1201` | 401 | `session_invalid` | token hash 不匹配或格式非法 | 否 |
| `SCO-1202` | 401 | `session_expired` | idle 或 absolute expiry | 是，refresh/login |
| `SCO-1203` | 401 | `session_revoked` | 主动注销、密码重置或管理员撤销 | 否 |
| `SCO-1204` | 401 | `session_key_mismatch` | session 与 `kid`/thumbprint 不匹配 | 否 |
| `SCO-1205` | 401 | `refresh_reuse_detected` | 旧 refresh token 被再次使用 | 否，撤销 token family |
| `SCO-1206` | 409 | `session_state_conflict` | 并发刷新或状态版本冲突 | 是，重新读取状态 |
| `SCO-1207` | 401 | `reauthentication_required` | 操作需要重新完成 primary auth | 否/进入登录流程 |

### 5.4 Credential 和证书错误 `SCO-13xx`

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-1300` | 401 | `credential_invalid` | credential 不存在或无法使用 | 否 |
| `SCO-1301` | 401 | `credential_pending` | 尚未完成确认 | 否/完成 enrollment |
| `SCO-1302` | 401 | `credential_revoked` | 已撤销 | 否 |
| `SCO-1303` | 401 | `credential_expired` | 已过期 | 否/重新 enrollment |
| `SCO-1304` | 409 | `credential_already_exists` | thumbprint 或设备约束冲突 | 否 |
| `SCO-1305` | 409 | `credential_rotation_conflict` | 轮换状态或版本冲突 | 是，重新获取状态 |
| `SCO-1306` | 400 | `public_key_invalid` | 公钥编码、曲线或参数非法 | 否 |
| `SCO-1307` | 401 | `certificate_invalid` | client certificate 链、SAN、EKU 或有效期失败 | 否 |
| `SCO-1308` | 401 | `certificate_binding_mismatch` | 证书与 credential/session 不匹配 | 否 |
| `SCO-1310` | 403 | `potp_context_creation_not_allowed` | 当前认证级别不允许创建/rotate seed | 否 |
| `SCO-1311` | 409 | `potp_confirmation_already_consumed` | seed confirm challenge/provision ID 已使用 | 否 |
| `SCO-1312` | 409 | `potp_context_rotation_conflict` | context generation 并发冲突 | 是，重新读取状态 |
| `SCO-1313` | 410 | `potp_confirmation_expired` | pending session/context 的确认窗口已过期 | 否，重新登录 |
| `SCO-1320` | 400 | `csr_invalid` | CSR 编码、签名或请求用途非法 | 否 |
| `SCO-1321` | 401 | `enrollment_transaction_invalid` | enrollment transaction 不存在、过期、撤销或用途不匹配 | 否 |
| `SCO-1322` | 503 | `certificate_issuer_unavailable` | CAM/PKI 暂不可用 | 是，仅可用同一 enrollment transaction/idempotency key 重试 |
| `SCO-1323` | 409 | `certificate_activation_pending` | 证书已签发但尚未完成客户端确认 | 是，完成 activation |
| `SCO-1324` | 202 | `certificate_revocation_pending` | SCO 已本地阻断，CAM 吊销/feed 发布仍在重试 | 是，查询状态；认证已拒绝 |

### 5.5 Primary auth 和 OTP 错误 `SCO-14xx/15xx`

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-1400` | 401 | `primary_auth_failed` | 账号密码或外部 IdP 结果失败，使用泛化信息 | 否 |
| `SCO-1401` | 423 | `account_locked` | 账号或风险策略临时锁定 | 按 Retry-After |
| `SCO-1402` | 403 | `enrollment_not_allowed` | 当前策略不允许登记新 key | 否 |
| `SCO-1403` | 401 | `user_potp_required` | 当前动作需要 user-POTP step-up | 否/转 step-up |
| `SCO-1404` | 401 | `user_potp_invalid` | 长字符串 user-POTP response 错误 | 否，增加失败计数 |
| `SCO-1405` | 401 | `user_potp_expired` | user-POTP challenge 超过有效期 | 否，创建新 challenge |
| `SCO-1406` | 401 | `user_potp_replayed` | user-POTP challenge 已使用 | 否 |
| `SCO-1407` | 423 | `user_potp_locked` | factor 失败次数达到阈值 | 按 Retry-After |
| `SCO-1408` | 409 | `user_potp_rotation_conflict` | user factor 轮换并发或版本冲突 | 是，重新读取状态 |
| `SCO-1409` | 401 | `recovery_required` | 需要恢复流程或恢复码 | 否 |
| `SCO-1410` | 401 | `user_potp_factor_invalid` | user-POTP factor 不存在、撤销或不匹配 | 否 |

在未认证 login/initial-enrollment/recovery 流程中，`account_locked`、`user_potp_locked`、账号不存在和 factor 不存在统一对外映射为 `SCO-1400 primary_auth_failed`；细分 code 只允许在已认证控制面或受控审计中返回，避免账号/factor 枚举。

### 5.6 传输、认证策略和限流错误 `SCO-16xx/20xx/30xx`

`SCO-20xx` 只表示 SCO 的认证策略或 step-up 结果；业务资源的 `403` 由网关、业务服务或独立授权层产生，不属于 SCO 核心业务码。

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-1600` | 400 | `https_required` | 非开发环境使用 HTTP | 否 |
| `SCO-1601` | 401 | `mtls_required` | 路由要求 mTLS 但未提供 | 否 |
| `SCO-1602` | 401 | `mtls_untrusted` | client certificate 不受信 | 否 |
| `SCO-1603` | 401 | `untrusted_proxy_context` | 来源代理、PROXY protocol 或 forwarded metadata 不可信 | 否 |
| `SCO-1604` | 401 | `gateway_attestation_invalid` | 内部 original request envelope 缺失或验签失败 | 否 |
| `SCO-2000` | 403 | `authentication_policy_denied` | 不满足认证策略或设备要求 | 否 |
| `SCO-2001` | 403 | `step_up_required` | 需要更高认证级别 | 否/进入 step-up |
| `SCO-2002` | 403 | `tenant_auth_policy_denied` | tenant 认证策略拒绝 | 否 |
| `SCO-3000` | 429 | `rate_limited` | 达到限流阈值 | 按 Retry-After |
| `SCO-3001` | 429 | `replay_rate_limited` | 重放/签名失败过多 | 按 Retry-After |
| `SCO-3002` | 429 | `enrollment_rate_limited` | enrollment/rotation 过频 | 按 Retry-After |

### 5.7 服务和依赖错误 `SCO-50xx`

| 业务码 | HTTP | type | 场景 | retryable |
| --- | ---: | --- | --- | --- |
| `SCO-5000` | 500 | `internal_error` | 未分类内部错误 | 由服务端决定 |
| `SCO-5001` | 503 | `session_store_unavailable` | session/Redis 不可用 | 是，短暂退避 |
| `SCO-5002` | 503 | `key_store_unavailable` | credential 持久库不可用 | 是，短暂退避 |
| `SCO-5003` | 503 | `kms_unavailable` | KMS/HSM 不可用 | 是，短暂退避 |
| `SCO-5004` | 503 | `identity_provider_unavailable` | 外部 IdP 不可用 | 是，短暂退避 |
| `SCO-5005` | 504 | `verification_timeout` | 网关到验证服务超时 | 是，但不可原样重放非幂等请求 |
| `SCO-5006` | 503 | `auth_policy_unavailable` | 认证策略服务/存储不可用 | 是；受保护路由 fail-closed |
| `SCO-5007` | 503 | `cam_unavailable` | CAM 证书状态/签发服务不可用 | 是；issue/renew 使用同一 transaction |
| `SCO-5008` | 503 | `trust_bundle_stale` | Gateway/SCO trust bundle 超过最大陈旧时间 | 否；先同步 bundle |
| `SCO-5009` | 503 | `revocation_status_unavailable` | 无法确认高风险证书撤销状态 | 否；高风险路由 fail-closed |

## 6. `WWW-Authenticate` 和重试提示

需要重新认证时使用标准 `WWW-Authenticate` challenge，例如：

```text
WWW-Authenticate: SCO realm="orders-api", error="challenge_required", challenge_endpoint="/v1/auth/challenges"
```

不在该 header 中放长期 token、POTP token 或任何 OTP seed。限流和锁定响应按需返回 `Retry-After`，其值不能精确暴露内部计数策略。

## 7. 网关状态映射

| SCO 决策/错误 | 网关对外行为 | 备注 |
| --- | --- | --- |
| allow | 继续转发 | 注入白名单身份头 |
| `401` 认证失败 | 原样返回 401 和 `WWW-Authenticate` | 不把内部细节透传 |
| `403` SCO 认证策略/step-up 失败 | 返回 403 | 业务授权 403 由外部授权层使用自己的错误域 |
| `429` | 返回 429 和受控 Retry-After | 网关与 SCO 限流要避免叠加误判 |
| `503/504` | 受保护路由 fail-closed | 记录依赖故障；健康检查摘除异常实例 |
| 其他未知状态 | 转换为 503 | 防止未知响应被误判为 allow |

## 8. 版本和兼容性

- `/v1` 内只允许向后兼容的字段追加；删除、语义改变和签名 profile 改变必须升级版本或明确 capability。
- 未知响应字段客户端必须忽略，未知必需能力客户端必须拒绝。
- 业务码永不复用；废弃 code 保留文档说明和迁移期。
- 发现文档、SDK 和网关插件必须在 CI 中做兼容性矩阵测试。
