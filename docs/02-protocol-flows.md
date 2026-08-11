# SCO 认证协议与流程设计

## 1. 协议原则

- 所有认证 proof 绑定 `purpose`、`tenant`、`audience`、credential、session、POTP context 和实际 HTTP 请求。
- challenge value 由服务端 CSPRNG 生成，成功后只能原子消费一次；时间步只负责有效期上下文。
- 设备请求使用 `SCO-POTP-OCRA/1`，并与 P-256 RFC 9421 HTTP Message Signature 同时验证。
- 用户二次认证使用独立 `SCO-USER-OCRA/1`，不复用设备 seed 或状态。
- HTTP 规范化和 body digest 必须按实际接收请求计算；不能信任客户端提交的 canonical string 或身份头。
- 认证成功不等于授权成功。SCO 输出 authentication context，资源授权由网关、业务服务或独立 PDP 决定。
- 静态 `js/css/wasm/png` 等 `public-static` 资源不带 POTP；受保护 `/api/**`、`/auth/**`、`/iam/**` 默认按 `request-protected` 执行，bootstrap 接口按专门 profile 处理。

## 2. 版本、编码和算法

| 项目 | v1 规则 |
| --- | --- |
| 协议版本 | `SCO/1` |
| 应用签名 | RFC 9421，ECDSA P-256 + SHA-256 |
| P-256 签名编码 | IEEE P1363 `r || s`，64 bytes；不接受未声明的 DER 转换 |
| `kid` | 服务端分配的 opaque credential ID；另保存 SPKI/JWK thumbprint |
| `sid` | session 标识，不是 bearer secret |
| challenge ID | opaque、不可猜测、与 value 分离 |
| challenge value | 32 bytes CSPRNG，传输为 base64url 无 padding |
| POTP profile | `SCO-POTP-OCRA/1`，suite `OCRA-1:HOTP-SHA256-0:QH64-T30S` |
| POTP response | 完整 HMAC 32 bytes，默认 base64url 无 padding 43 字符 |
| user factor | `SCO-USER-OCRA/1`，独立 seed、factor ID 和 challenge |
| HTTP digest | SHA-256 `Content-Digest`，按 RFC 9530/HTTP profile 处理 |
| 浏览器应用通道 | 可选 `SCO-BROWSER-AC/1`：WSS + application certificate PoP + ephemeral P-256 ECDH + HKDF-SHA-256 + AES-256-GCM |
| 时间 | API 字段使用 RFC 3339 UTC；RFC 9421 `created/expires` 使用 Structured Field Integer Unix 秒；OCRA T 使用 8-byte Unix time-step |

RFC 6287 是 OCRA 的计算规范，不是 HTTP 认证规范。SCO profile 必须声明 Q 的生成、OCRA DataInput 字节顺序、输出编码和错误处理，并提供自有向量；不把任意 HMAC 拼接公式称为 OCRA。

## 3. Route authentication policy

| profile | 典型路由 | 要求 |
| --- | --- | --- |
| `public-static` | `*.js`、`*.css`、`*.wasm`、`*.png`、字体、公开 favicon | 仅 TLS；不要求 session、签名或 POTP，允许公共缓存。 |
| `login-bootstrap` | login challenge、login、新 session seed 返回 | TLS、login challenge、P-256 key proof、primary identity；按策略可要求 user-POTP。 |
| `initial-enrollment` | 首个 application credential/CSR | primary identity + 一次性 enrollment transaction/invite/admin approval + 新 key PoP。 |
| `challenge-issue` | 获取 request/step-up/rotation challenge | 有效 session + CSRF/Origin + 限流；不要求目标 challenge/POTP。 |
| `channel-bootstrap` | channel challenge、WebSocket Upgrade 和 `SCO-BROWSER-AC/1` 握手 | outer TLS、active session、CSRF/Origin、一次性 channel challenge；不要求已有 channel。 |
| `signed-only` | 明确列出的低风险幂等读取 | session、一次性 challenge、P-256 签名；不带 POTP。 |
| `request-protected` | `/api/**`、受保护 `/auth/**`、`/iam/**` | session、P-256 签名、OCRA/POTP、请求 challenge；高风险再 step-up。 |
| `mtls-request-protected` | 服务间/企业设备/管理入口 | `request-protected` + CAM mTLS、trust/revocation 检查。 |
| `browser-channel-request-protected` | 需要浏览器端到端密文的 API | `request-protected` + `SCO-BROWSER-AC/1` application certificate handshake/record；不是 native mTLS。 |

profile 由服务端依据 route、tenant、audience 和 auth policy version 选择，客户端不能通过缺少头部协商降级。challenge 响应返回选定 profile/version，客户端只能回显并签名。`/auth` 目录下的 challenge、initial enrollment、login、seed confirm、channel establish 和 recovery 使用专门 profile；没有 credential/seed/channel 的 bootstrap 阶段不能要求尚未建立的 proof。

## 4. HTTP Message Signature Profile

首版使用 RFC 9421，不自定义 signature base。SCO profile 至少覆盖：

- `@method`
- `@authority`
- `@path`
- `@query`
- `content-digest`（无 content 使用空 content 的 SHA-256）
- `content-type`、`content-encoding`（存在时必须覆盖）
- `sco-auth-profile`
- `sco-auth-policy-version`
- `sco-key-id`
- `sco-audience`
- `sco-potp-context`（需要 POTP 时）
- `sco-challenge-id`
- `sco-challenge`
- `sco-time-step`（需要 POTP 时）
- `sco-potp`（需要 POTP 时）

签名参数至少包含 Structured Field Integer `created`、`expires`，以及 `keyid`、`alg="ecdsa-p256-sha256"` 和 `tag="sco-request-v1"`。`created/expires` 均为 Unix 秒；服务端允许最多 30 秒时钟偏差，signature lifetime 不超过 45 秒，且 `created <= expires`，`expires` 不得晚于 challenge、session 和 route policy 的最早截止时间。每个签名 label 只允许一个有效签名。`keyid` 必须等于服务端 session 中的 `kid`，并与 `SCO-Key-Id` 回显一致。

P-256 签名使用 WebCrypto 可生成的 ECDSA SHA-256 key，算法标识固定为 `ecdsa-p256-sha256`，签名字节固定为 raw P1363 `r || s` 64 bytes。RFC 9421 的 `Signature`/`Signature-Input` 使用 Structured Fields 语法；byte sequence 采用其规定的 base64 表示，不能把 signature base 或所有字段笼统写成 base64url。

`@method`、`@authority`、`@path` 和 `@query` 完全使用 RFC 9421 derived component 值：method 不改变大小写，`@query` 保留 RFC 规定的 `?` 形式，不排序、不 percent-decode、不按表单参数重编码。v1 不给“无 query”和“空 query”分配不同业务语义；需要区分时必须额外覆盖 RFC 9421 `@request-target`，不能自行发明 query canonicalization。

`Content-Digest` 使用 RFC 9530 严格 Structured Field Dictionary，v1 只接受一个 `sha-256` member。摘要输入是去除 HTTP transfer framing 后、执行任何 `Content-Encoding` 解码前的实际 message content bytes；Gateway 不得在验签前后重压缩或改写 content。存在 `Content-Type`/`Content-Encoding` 时必须一并签名；需要转换的路由在边缘先验证原请求，再为内部请求创建独立 envelope/digest。

服务端和网关必须从实际请求重新计算 covered components，并拒绝：

- 方法、authority、路径或 query 在代理链上存在无法解释的改写。
- `Content-Digest` 与实际 message content bytes 不一致，digest 有多个/未知算法，或 content 无法可信重算。
- 同一安全 header 重复出现且 profile 未定义合并规则。
- 签名算法、曲线、keyid 或时间参数不在 allowlist。
- 客户端伪造 `X-Forwarded-*`、证书属性或内部身份头。

## 5. Challenge 设计

### 5.1 记录和绑定

服务端内部使用下列通用 superset；每个 purpose 只允许其 profile 规定的字段：

```text
challenge_id
value_hash
purpose              login | request | step-up | key-rotation | seed-confirm | channel-establish
tenant_id
subject_id           optional for anonymous login
session_key          optional before session creation
kid                  optional for bootstrap, required for bound request
potp_context_id      required for request POTP
generation
seed_version
audience
authentication_profile
auth_policy_version
application_channel_credential_id  optional for channel-establish
channel_profile                    optional for channel-establish
channel_endpoint                   optional for channel-establish
channel_max_lifetime               optional for channel-establish
method                required for request, absent for channel-establish
authority             required for request, absent for channel-establish
path                  required for request, absent for channel-establish
query_component_hash  required for request, absent for channel-establish
content_digest        required for request, absent for channel-establish
time_step            optional for user-POTP
issued_at
expires_at
status               issued | consumed | expired | revoked
```

服务端只保存 `value_hash`，不必把明文 value 写入持久库。所有 credential/context/generation/seed version 从服务端 session 或 enrollment transaction 派生；客户端回显不能选择内部对象。challenge endpoint 按 IP、tenant、subject hint、session、credential、audience 和 purpose 限流；匿名 login challenge 不泄露账号存在性。

### 5.2 Challenge 发放认证

- `purpose=login|initial-enrollment`：使用 `login-bootstrap`/`initial-enrollment`，不要求 session、POTP 或已有 credential；只做 TLS、泛化响应和严格限流。
- `purpose=request|step-up|key-rotation|seed-confirm`：使用 `challenge-issue`，要求有效 session cookie/bearer；浏览器同时校验 CSRF token 和 Origin。该接口不要求尚未签发的目标 challenge/POTP。
- `purpose=channel-establish`：使用 `channel-bootstrap`，要求 active session、CSRF/Origin、application-channel credential、audience、endpoint 和 channel profile；不要求尚未建立的 channel proof。
- 服务端根据目标 route 决定 audience、authentication profile 和 auth policy version，并写入 challenge；客户端提交的 profile 只做期望值，不能降级服务端结果。

### 5.3 原子消费

除第 5.4 节的 `channel-establish` 外，普通 challenge 按以下顺序消费：

1. 先检查格式、大小和基础策略，避免任意无效请求放大资源消耗。
2. 验证 session、credential、签名和 POTP/context 绑定。
3. 以 `challenge_id + session_key/kid + purpose` 为条件，把 `issued` compare-and-set 为 `consumed`。
4. 只有一个并发验证可以成功；其他请求返回稳定 replay 业务码。
5. 过期、撤销或已消费 challenge 不恢复、不延长、不重新绑定。

Redis 可使用 Lua、事务或等价的 compare-and-delete/CAS 语义，禁止 `GET` 后再独立 `DEL`。

### 5.4 Channel challenge

`purpose=channel-establish` 使用通用记录的独立 specialization：`challenge_id/value_hash`、session key、
tenant、audience、application-channel credential、outer origin/authority、WebSocket
endpoint、channel profile、target authentication profile、auth policy version、最大 channel lifetime、issued/expires
和状态。服务端以固定 encoder 计算 `channel_challenge_context_hash` 覆盖这些不可变
字段；签发时不可能预先绑定尚未产生的 transcript。后续 handshake transcript
必须包含 challenge ID/value、context hash 和 issued/expires，服务端再与原记录比较。

服务端只有在 client/server PoP、Finished 和 ClientFinished 全部通过后，才以
`challenge_id + session_key + application_channel_credential_id` 做一次 CAS，并在
同一事务/等价原子边界创建 active channel state。只有 CAS 获胜的握手收到加密的
`ChannelEstablished`；并发失败者关闭为 replay。inner request 只消费自己的
`purpose=request` challenge，不再次消费 channel challenge。

## 6. 服务发现

`GET /.well-known/sco` 返回公开能力和策略摘要：

```json
{
  "protocol": "SCO/1",
  "issuer": "https://auth.example.com",
  "supported_profiles": [
    "login-bootstrap",
    "initial-enrollment",
    "challenge-issue",
    "channel-bootstrap",
    "signed-only",
    "request-protected",
    "mtls-request-protected",
    "browser-channel-request-protected"
  ],
  "signature": {
    "profile": "sco-http-rfc9421-p256-1",
    "algorithms": ["ecdsa-p256-sha256"],
    "signature_encoding": "p1363-raw-64"
  },
  "potp": {
    "profile": "SCO-POTP-OCRA/1",
    "ocra_suite": "OCRA-1:HOTP-SHA256-0:QH64-T30S",
    "response_encoding": "base64url-43"
  },
  "identity_providers": ["ldap", "oidc"],
  "transport": {"https_required": true, "mtls": "route-dependent"},
  "application_channel": {
    "required": "route-dependent",
    "profile": "SCO-BROWSER-AC/1",
    "transport": "wss",
    "endpoint": "wss://auth.example.com/v1/auth/channels",
    "certificate_profile": "browser-application-channel-v1",
    "trust_bundle_version": "tb-app-channel-42"
  },
  "auth_policy_version": "auth-policy-1"
}
```

发现文档不能包含 seed、私钥、内部地址、账号是否存在或可关闭安全校验的开关。客户端只接受配置的可信 issuer，并拒绝未知的必需 profile/算法。发现文档不能直接下发一个未被本地锚或签名 bundle 认证的新 CA；application-channel trust bundle 的更新规则见独立 profile。

## 7. 首个 Credential Enrollment

首台设备没有已登记 credential，不能要求它用“原 credential”建立信任。v1 使用一次性 enrollment transaction：

1. 客户端通过 TLS 完成 primary identity（本地账号、LDAP/AD、OIDC），并按 tenant policy 提供 invite code、管理员批准或已有 user-POTP/recovery proof。
2. SCO 创建短 TTL、一次性的 `enrollment_transaction_id`，绑定 tenant、subject、允许的 credential profile 和 auth policy version；对未认证调用方仍使用泛化响应。
3. 客户端本地生成 P-256 application key，提交 public JWK/SPKI thumbprint，并用新私钥签署 enrollment challenge 完成 PoP。
4. SCO 的信任锚来自已验证的 primary identity/enrollment transaction，而不是“新 key 能验证自己的签名”。通过后把 application credential 标为 active。
5. native/service 若需要 mTLS，再提交独立 P-256 CSR；SCO 作为 RA 调 CAM，完成证书 PoP 和 `signing_credential -> mtls_credential -> subject/device` 绑定。
6. enrollment transaction 原子消费；重复提交只允许同一 idempotency key、同一 public-key/CSR thumbprint 返回同一结果。

完成 application-signing enrollment 后再进入登录流程。若 tenant policy 启用浏览器
应用通道，客户端在 login、active session 和必要 seed-confirm 后启动独立强认证
credential transaction，生成不可导出的 `application_channel_key`，提交
`browser-application-channel-v1` CSR/PoP；SCO/CAM 建立
`signing_credential -> application_channel_credential -> subject/device` 绑定。
该证书只用于 `SCO-BROWSER-AC/1`，不填充 native mTLS 字段。丢失全部 credential 时，
recovery transaction 使用相同信任模式重新登记，不恢复旧私钥或旧 seed。

## 8. 登录和 seed 下发

### 8.1 登录流程

```text
Client SDK                 SCO Auth                 IdentityProvider/CAM
    |                          |                              |
    |-- GET discovery -------->|                              |
    |-- POST login challenge ->|                              |
    |<-- challenge ------------|                              |
    |                          |                              |
    |-- sign login transaction>|                              |
    |                          |-- verify primary identity ->|
    |                          |<-- verified assertion -------|
    |                          |-- create session/context --->|
    |                          |-- optional CAM/credential -->|
    |<-- session + context seed |                              |
```

login 请求在 TLS 内传送账号密码或外部身份的一次性结果，并携带 `login_transaction_id` 和 `Idempotency-Key`：

- `tenant`/issuer context、`kid` 和已登记 application credential 引用。
- login challenge ID/value、purpose、audience。
- 覆盖 login transaction、tenant、audience、key ID 和 primary auth binding 的 P-256 签名。
- 如策略要求，独立 user-POTP response；不把密码或长期 access token 放入 query。

服务端规则：

1. 检查 challenge purpose、tenant、audience、TTL 和一次性状态。
2. 验证 P-256 key proof；已有 credential 必须 active 且 thumbprint/keyid 匹配。
3. 未登记 credential 不允许直接 login，必须先完成 initial enrollment；不能因“公钥验签成功”自动获得账号信任。
4. 调用配置的 `IdentityProvider` 获取已验证 subject；失败、未知账号和签名错误对外使用泛化错误。
5. 所有成功登录创建全新的 session，防止 session fixation。
6. 为每个新 session 创建独立 POTP context，并在该 login transaction 响应中逻辑一次返回 seed。
7. `login_transaction_id + Idempotency-Key + kid` 唯一确定结果；pending TTL 内安全重试返回相同结果，confirm 超时后 session/context 一并撤销。

### 8.2 登录响应

```json
{
  "request_id": "req_01...",
  "session": {
    "sid": "sid_01...",
    "delivery": "http-only-cookie",
    "auth_level": "p256+primary-auth",
    "idle_expires_at": "2026-08-07T12:30:00Z",
    "absolute_expires_at": "2026-08-07T20:00:00Z"
  },
  "potp_provision": {
    "profile": "SCO-POTP-OCRA/1",
    "potp_context_id": "ptc_01...",
    "generation": 1,
    "seed_version": 1,
    "status": "pending",
    "seed": "base64url...",
    "provision_id": "prov_01...",
    "confirmation_endpoint": "/v1/auth/potp/confirm",
    "confirm_expires_at": "2026-08-07T12:01:00Z"
  },
  "auth_policy_version": "auth-policy-1"
}
```

响应 `Cache-Control: no-store`。浏览器通过同源 Gateway/BFF 设置 `__Host-`、`Secure; HttpOnly; SameSite` cookie，SDK 脚本读取 seed 响应并导入 WebCrypto；这降低导出风险，但不能阻止同源 XSS 调用 key 或发起认证请求。原生客户端把 token/seed 分别交给 OS secure store。每个新 session login 都下发自己的 seed；refresh、普通 API、已有 session re-auth 和 confirm 不返回 seed。

v1 把受控 TLS termination Gateway 纳入 seed 信任边界，要求不缓存、不记录并通过内部 mTLS 转发。不能信任 Gateway 的部署必须让该响应 TLS passthrough/直通 SCO；HPKE 只有在定义独立 recipient key 和 envelope profile 后才能启用，不复用 application signing key。

### 8.3 Seed Confirm

客户端导入 seed 后，通过 `challenge-issue` 获取 `purpose=seed-confirm` challenge，再调用 `POST /v1/auth/potp/confirm`。请求携带 session、`provision_id`、`potp_context_id`、generation、seed version、P-256 signature 和使用 pending seed 计算的 OCRA response。服务端只从 session 派生 pending context，验证后原子切换为 `active`；响应只返回状态和版本，不返回 seed。

confirm 超时、网络结果未知或本地导入失败时，pending session/context 到期撤销，客户端重新 login 创建新 session/generation。不存在“重新读取同一个旧 seed”的补发 API。

## 9. 受保护请求流程

### 9.1 标准流程

```text
Client                    Gateway/API                 SCO Auth
  |                            |                          |
  |-- POST challenge ----------+------------------------->|
  |<---------------------------+-- challenge -------------|
  |                            |                          |
  |-- API + cookie + OCRA + P-256 signature ------------->|
  |                            |-- trusted verify -------->|
  |                            |<-- allow/step-up/deny ----|
  |<---------------------------+-- downstream response ---|
```

request challenge 的上下文至少包含：

```json
{
  "purpose": "request",
  "audience": "orders-api",
  "authentication_profile": "request-protected",
  "auth_policy_version": "auth-policy-1",
  "potp_context_id": "ptc_01...",
  "method": "POST",
  "authority": "api.example.com",
  "path": "/v1/orders",
  "query_component": "?status=open",
  "content_digest": "sha-256=:...:",
  "content_type": "application/json",
  "content_encoding": "identity"
}
```

客户端按 [POTP Profile](06-potp-dynamic-token-profile.md) 计算 43 字符 response，再对同一请求签名。POTP token 不能从一个 URL、audience、body 或 session 搬到另一个上下文。

### 9.2 Gateway/SCO 验证顺序

1. Gateway 根据 route 配置确定 profile/audience，清理客户端内部头，预检 TLS/mTLS，并捕获 rewrite 前 RFC 9421 components 和实际 content digest。
2. Gateway 通过内部 mTLS + signed envelope 把完整客户端 signature fields 和原始请求上下文交给 SCO；v1 不只传“已验签”布尔值。
3. SCO 验证 Gateway envelope，再用 cookie 或 bearer token hash 查找 session；两者同时存在时拒绝。
4. SCO 检查 session 状态、版本、idle/absolute expiry，并从服务端状态派生 credential ID、`kid`、POTP context、generation、seed version 和 auth policy version。
5. SCO 取得 application credential 公钥，验证 P-256 RFC 9421 signature；客户端回显的 key/context/profile/version 只能做一致性检查。
6. 如果 profile 要求 POTP，SCO 检查 context 并解封装 session 指定 seed，重算 OCRA response。
7. SCO 原子消费 challenge，并更新 session/context 的必要状态。
8. SCO 按 policy 返回 `valid`、`step-up` 或 `deny`，只输出最小身份上下文。
9. Gateway/业务服务/独立 PDP 再执行资源授权。

`public-static` 不进入上述数据面；`signed-only` 跳过 POTP 但仍使用一次性 challenge；`login-bootstrap` 使用 login challenge 和 primary/user factor，不依赖未建立的 request context。

## 10. Session refresh、注销和撤销

### 10.1 Refresh

- refresh 必须使用当前 session、active credential 和符合 profile 的 request proof；route policy 可要求 user-POTP。
- 服务端原子轮换 token，旧 token 进入 reuse detection。
- refresh 不自动重新下发 POTP seed；如果 context 仍 active，沿用当前 context；如果 context 丢失或风险升高，进入 rotation/recovery。
- absolute expiry 到期后必须重新 login/bootstrap，不能无限滑动延长。

### 10.2 Logout 和批量撤销

`POST /v1/auth/logout` 撤销当前 session，重复调用幂等。密码重置、外部 IdP 撤销、credential 泄露或管理员操作可以撤销 subject 下的全部 session，并按策略级联撤销 POTP context。

### 10.3 Credential 撤销

撤销 credential 后，新 challenge 不再发放；关联 session/context 立即标记 revoked 或在约定传播时间内失效。正在使用的 challenge 不能绕过 credential 状态检查；恢复必须重新 enrollment。

## 11. Credential enrollment 和轮换

1. 首个 application credential 使用第 7 节的 enrollment transaction；已有用户轮换则使用 active credential 或 user-POTP/管理员恢复授权 rotation intent。
2. 客户端本地生成独立 P-256 application key 并提交 public JWK/SPKI thumbprint；私钥不上传。
3. SCO 创建 pending signing credential，验证新 key proof-of-possession，激活后建立 subject/device 绑定。
4. native/service 另生成 mTLS key/CSR，SCO 按策略调用 CAM issue；v1 不复用 application signing SPKI。
5. SCO 校验 CAM 返回 native mTLS 或 application-channel 证书的 SPKI、SAN、EKU、issuer、有效期和撤销版本，再按 profile 建立独立绑定；不同证书用途不能互相填充。
6. credential rotation 触发当前 session 的 POTP rotation；新 seed 只在 `/v1/auth/potp/rotate` 的新 generation 响应中返回，并完成 seed-confirm，不创建可重复读取旧 seed 的 provision。

证书轮换由 SDK 提前触发，CAM 负责签发/吊销，SCO 负责绑定/激活和 session 影响，Gateway 负责 trust/revocation feed 更新。旧 credential/context 的 overlap 必须短、可审计、有截止时间。

## 12. User-POTP 和 step-up

- `/v1/auth/step-up/verify` 为具体 login 或动作创建 user-POTP challenge。
- 客户端使用独立 user factor seed 按 `SCO-USER-OCRA/1` 生成长 response。
- 服务端校验 factor 状态、purpose、subject、resource/action、TTL，并原子消费 user challenge。
- 成功后返回一次性 step-up token，绑定 `sid + subject + purpose + resource + action + expires_at`。
- step-up token 不能当普通 session bearer，也不能用于另一个动作或资源。
- factor 失败计数、锁定、rotation、recovery code 和管理员解锁单独审计。

## 13. 重试、并发和异常

| 场景 | SDK 行为 | 服务端行为 |
| --- | --- | --- |
| challenge 获取超时 | 重新获取，不复用未知状态的 value | 原 challenge 自然过期 |
| 签名请求网络超时 | 非幂等请求不自动重放；使用查询/idempotency key | 已消费 challenge 不恢复 |
| challenge replay | 丢弃本地 challenge，重新获取并告警 | 原子拒绝并记风险事件 |
| session 过期 | refresh 或重新 login | 返回 401 稳定业务码 |
| KMS/KV/IdP 不可用 | 受保护请求 fail-closed，按 retryable 规则退避 | 返回 503/504，不返回内部原因 |
| 客户端时钟偏差 | 使用 challenge 返回的 `time_step/server_time` 校准 | 按 challenge issued/expires 和 profile 校验 |
| 下游 5xx | 仅对幂等或带 idempotency key 请求重试 | challenge 仍只消费一次 |

## 14. 浏览器应用层证书通道

`SCO-BROWSER-AC/1` 是原生 HTTPS 之上的应用层 profile，详细 wire 规则见
[浏览器 WASM 应用层证书通道 Profile](10-browser-wasm-application-channel.md)。
它只在服务端 policy 选择 `browser-channel-request-protected` 时启用，不能由
客户端通过省略头部或声明“不支持”来降级到更弱 profile。

### 14.1 Enrollment 和建立前提

1. 浏览器先完成既有 primary identity、application-signing credential、session 和必要的 seed-confirm；channel certificate 不能作为无 credential bootstrap 的自信任来源。
2. 浏览器在 WebCrypto 创建独立的不可导出 P-256 channel key。WASM 可以组装 CSR 的 `CertificationRequestInfo`，WebCrypto P1363 signature 必须转换为 PKCS#10 ECDSA DER；私钥不进入 WASM。
3. SCO 作为 RA 调 CAM 使用独立 application-channel certificate profile 签发 client leaf；SCO 校验 SPKI、SAN、EKU、TTL 和 revocation metadata 后执行 activation proof。
4. channel 建立前通过 `purpose=channel-establish` challenge 绑定 session、tenant、audience、endpoint、profile 和 policy version；浏览器必须满足 CSRF/Origin 检查。

### 14.2 Handshake 和记录

1. 浏览器通过同源 `wss://.../v1/auth/channels` 完成浏览器管理的 outer TLS 和 WebSocket upgrade；服务端严格校验 Origin 和 subprotocol。
2. ClientHello 先发送 nonce、临时 P-256 ECDH public key 和 channel challenge，不在明文发送稳定 client certificate。
3. ServerHello 返回临时 ECDH public key、独立 server application-channel certificate chain、server signature、channel ID/binding 和选定 policy。浏览器用受控 public trust/revocation bundle 在 WASM/受限解析器中验证 RFC 5280 受约束链、SAN/EKU、有效期、freshness 和签名。
4. 双方用临时 ECDH + HKDF-SHA-256 先派生方向隔离的 handshake/Finished keys；application traffic keys 只有在最终 ClientFinished transcript 验证后派生。application-channel certificate key 只签署 transcript，不能直接加密或派生 record key。
5. 浏览器在加密的 ClientAuth 中发送 client certificate chain，并用该证书私钥对同一 transcript 做 PoP；SCO/terminator 独立检查证书状态、session binding、audience 和 revocation freshness。
6. 双方完成 ServerFinished/ClientFinished 后，服务端原子消费 channel challenge 并创建短期 channel state，再发送加密 `ChannelEstablished`；任一证书、signature、Finished、CAS 或 AEAD 验证失败都 fail-closed。
7. 每个方向使用独立 AES-256-GCM key/IV 和单调 sequence；重复、回退、跳号、跨 channel 或方向错误的 record 拒绝。第一版达到阈值时用新 challenge/ephemeral key 重建 channel，不在原 channel 重置 sequence。channel 过期、session/certificate 撤销或 trust freshness 超限时关闭。

### 14.3 与现有请求 proof 的关系

第一版内层 request 仍携带适用的 RFC 9421 P-256 signature、request challenge 和
OCRA/POTP。channel terminator 解密后按现有 `request-protected` 语义验证实际
inner method/path/query/content digest，再向 SCO 提交可信 channel context。

`browser-channel-request-protected` 的 `purpose=request` challenge 也必须通过已建立
channel 的加密 `RequestChallengeRequest/Response` control record 获取。客户端不能
先调用 outer `/v1/auth/challenges` 暴露 inner method/path/query/content digest，再
声称 Gateway 看不到 inner metadata。terminator 从 channel state 派生 session、
credential、tenant 和 audience，并把解密后的目标请求上下文交给 challenge service。

application-channel certificate、channel ID、transcript hash 和 record sequence
只能进入新增的 `application_channel` context，不能写入 `transport.mtls_verified`
或填充 `mtls_cert_thumbprint`。这保证“应用层类 mTLS”和 native mTLS 的审计、撤销
及策略语义不混淆。

### 14.4 Gateway 边界

Gateway 可以验证 outer TLS、Origin、frame size、限流和自身 attestation，然后通过
内部 mTLS + signed envelope 转发 opaque frames。若 Gateway 不属于 inner plaintext
信任边界，必须由 SCO/专用 channel terminator 解密和验证；Gateway 不能依据客户端
自报的 certificate header、channel ID 或 inner digest 放行。

该模式不是 TLS passthrough：外层 TLS 可以在 Gateway 终止，但内层 frame 仍端到端
加密。与此同时，outer host、endpoint、cookie、大小和时序仍可能被 Gateway 看到。

## 15. mTLS 与应用签名组合

mTLS 证明连接上的 client certificate，P-256 应用签名绑定具体 HTTP 请求，OCRA/POTP 绑定服务端一次性 challenge。三者互补但不互相替代：

- `request-protected` 可以在没有 mTLS 的浏览器 HTTPS 上工作。
- `mtls-request-protected` 额外要求 CAM trust chain、SAN/EKU、有效期和撤销 freshness。
- v1 的 application signing credential 与 CAM mTLS credential 使用两个独立 P-256 key，并由 SCO 显式绑定。
- TLS 在网关终止时，网关只能通过内部受认证链路传递可信证书属性；不能让客户端伪造 `X-Client-Cert`。

## 16. HTTP 开发模式

HTTP 仅允许 loopback、非生产、测试账号、测试 seed 和不出网的协议测试。SDK 默认拒绝共享网络、容器入口和真实租户使用 HTTP；任何真实密码、session、POTP seed 或生产证书都不能在该模式传输。
