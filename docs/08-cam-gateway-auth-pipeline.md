# CAM 与网关认证流水线

本文细化 [传输模式、客户端证书与代理边界](07-transport-certificate-proxy.md) 中的 CAM 调用和 mTLS 数据面顺序。

## 1. 架构决策

证书签发和生命周期由独立的 `CAM`（CA Manager）负责；SCO Auth 不持有 CA 私钥，只作为 RA 调用 CAM。native/service 的 mTLS 请求先由 Nginx/APISIX 完成 TLS 层证书预检，再交给 SCO Auth 完成 credential 绑定、P-256 请求签名、OCRA/POTP、challenge 和 session 验证。公网浏览器默认不要求原生 mTLS；可选 `SCO-BROWSER-AC/1` 使用独立 application-channel certificate，在原生 HTTPS/WSS 上由 SCO/专用 terminator 验证内层 handshake/record。

```text
Client
  | HTTPS+mTLS
  v
Nginx / APISIX
  | 1. TLS handshake
  | 2. CA chain / expiry / EKU / revocation-cache precheck
  | 3. capture original request before rewrite
  v
SCO Auth
  | 4. credential/certificate binding and status
  | 5. P-256 application signature + OCRA/POTP
  | 6. challenge atomic consume + session validation
  v
External authorization / Downstream service

SCO Auth -- internal mTLS --> CAM
          issue / renew / revoke / status / trust-bundle
```

## 2. 组件边界

| 组件 | 负责 | 不负责 |
| --- | --- | --- |
| CAM | CA/HSM、证书策略、签发、续期、吊销、序列号、CRL/OCSP、trust/revocation feed | 用户密码、session、POTP、业务授权 |
| SCO Auth | 请求码、IdentityProvider、用户/设备认证、CSR proof、CAM 调用、application credential、application-channel credential、POTP、challenge、session、认证结果 | CA 私钥、浏览器 outer TLS 握手、业务资源权限 |
| Nginx/APISIX | outer TLS/mTLS 终止、CAM native trust bundle 预检、原始请求捕获或 application-channel opaque frame 转发、route profile enforcement、内部认证调用、头清理 | 用户密码、seed、CA 私钥、credential 真相源、未经授权的 inner channel plaintext |
| 业务授权层 | resource/action/role/data policy | 证书签发和认证材料生命周期 |

SCO 与 CAM 的关系是 RA 到 CA Manager：SCO 对“谁可以申请哪类证书”负责，CAM 对“CSR 是否符合证书策略，以及如何安全签发”负责。CAM 不能仅凭 SCO 传入的任意 SAN/role 无条件签发，仍需独立执行算法、EKU、SAN namespace、有效期和 CA policy allowlist。

## 3. CAM 职责

### 3.1 密钥与证书管理

- Root/intermediate CA key 只位于 HSM/KMS 或专用签名设施，应用配置和数据库不出现私钥明文。
- 管理 issuer、serial、SKI/AKI、证书 profile、SAN namespace、KeyUsage、EKU 和最大有效期。
- 签发 client certificate、内部服务证书及必要的 intermediate chain；不同用途使用独立 profile/中间 CA。
- 管理 CA 和 client certificate 的 renew、revoke、suspend（如确有需要）和审计。
- 发布版本化、签名的 trust bundle、CRL/OCSP 或等价 revocation feed。
- trust bundle/feed 的分发签名 key 与 CA certificate signing key 分离，降低分发系统被攻破时的 CA 风险。
- 支持 root/intermediate 轮换的旧新 trust overlap、激活时间、撤销时间和回滚窗口。

证书轮换责任固定为：SDK 在证书接近过期时生成新 P-256 key/CSR 并发起请求，SCO 作为 RA 验证绑定和激活，CAM 使用 HSM 签发/吊销，Gateway 热更新 trust/revocation feed。客户端只携带 CAM 的公有 trust bundle，不携带 CA 私钥，也不能在请求中指定任意 CA。

启用浏览器应用通道时，CAM 另外维护：

- `browser-application-channel-v1` client leaf profile 和独立 intermediate/EKU。
- `server-application-channel-v1` server certificate profile；服务端私钥使用 HSM/KMS。
- application-channel trust bundle、revocation feed、minimum version 和 freshness；不能与 native mTLS bundle 通过字段复用混淆。
- 证书只绑定 subject/device/service identity 和 channel purpose，不承载业务 role/action。

application-channel certificate 在 WebSocket 内层握手中验证，不参与浏览器原生
TLS ClientHello。SCO/terminator 必须对 server/client certificate chain 和同一
transcript 的双方 PoP 独立验证；客户端 WASM 的验证结果不能替代服务端验证。

### 3.2 CAM 不应承担

- 不接收最终客户端的密码、session token、POTP seed 或 user-POTP。
- 不直接相信客户端提交的 user/client metadata。
- 不向客户端返回私钥，也不为普通客户端生成可导出的私钥。
- 不维护业务角色或资源授权；证书只放稳定 subject/device/service identity。

## 4. SCO 到 CAM 调用契约

CAM API 仅允许 SCO/受控管理员通过内部 mTLS 和服务身份访问。建议内部接口：

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| POST | `/internal/v1/certificates/issue` | 根据已验证 CSR 和 certificate profile 签发证书 |
| POST | `/internal/v1/certificates/{serial}/renew` | 使用新 CSR 续期/轮换证书 |
| POST | `/internal/v1/certificates/{serial}/revoke` | 吊销证书并发布 revocation version |
| GET | `/internal/v1/certificates/{serial}/status` | 查询证书状态和 revocation reason |
| GET | `/internal/v1/trust-bundles/{profile}` | 获取签名、版本化 trust bundle 和有效窗口 |
| GET | `/internal/v1/revocations/{profile}` | 获取 CRL/增量撤销 feed 或 OCSP 配置 |

### 4.1 Issue 请求

```json
{
  "enrollment_transaction_id": "enr_01...",
  "idempotency_key": "idem_01...",
  "tenant_id": "tenant_a",
  "subject_id": "sub_123",
  "credential_id": "cred_123",
  "certificate_profile": "client-mtls-v1",
  "csr": "-----BEGIN CERTIFICATE REQUEST-----...",
  "requested_identity": {
    "uri_san": "sco://tenant_a/subjects/sub_123/devices/dev_456"
  },
  "requested_ttl_seconds": 86400,
  "sco_attestation": "signed-ra-context"
}
```

CAM 必须重新验证 CSR 自签名、SPKI 算法/长度、SAN namespace、profile、TTL 和 SCO 服务身份。`subject_id` 或 SAN 不能由客户端绕过 SCO 直接指定。

### 4.2 Issue 响应

```json
{
  "certificate": "-----BEGIN CERTIFICATE-----...",
  "intermediate_chain": ["-----BEGIN CERTIFICATE-----..."],
  "serial": "...",
  "certificate_thumbprint": "sha256:...",
  "spki_thumbprint": "sha256:...",
  "issuer_id": "cam-int-client-01",
  "certificate_profile": "client-mtls-v1",
  "trust_bundle_version": "tb-client-42",
  "revocation_version": "rv-client-99",
  "not_before": "2026-08-07T12:00:00Z",
  "not_after": "2026-08-08T12:00:00Z"
}
```

SCO 必须校验响应证书公钥与 CSR SPKI 一致、SAN/用途符合申请，并将 serial/thumbprint/issuer/profile/generation 写入 pending credential。客户端用新私钥完成 activation proof 后，SCO 才将 credential 标记 active。

### 4.3 幂等和故障

- `authenticated caller + tenant + operation=issue + certificate profile + enrollment transaction + idempotency key + CSR thumbprint` 唯一确定一次签发。
- CAM 重试必须返回同一签发结果或明确冲突，不能重复生成多张无关联证书。
- 请求码在 SCO 中使用 `issued -> reserved -> consumed`；CAM 临时失败只允许同一 transaction 重试。
- revoke 先在 SCO 持久 credential 状态中原子标记 `revoked` 并立即阻断认证，再异步调用 CAM 发布吊销和 feed；CAM 暂时不可用时返回可审计的 `certificate_revocation_pending`，不能恢复本地拒绝状态。

### 4.4 浏览器 application-channel issue

`certificate_profile=browser-application-channel-v1` 的 issue 请求仍要求浏览器
本地生成 key、CSR 自签名和 SCO enrollment/primary identity 证明。由于浏览器
WebCrypto 私钥不可导出，TypeScript/WASM 只能组装 `CertificationRequestInfo`、
调用 WebCrypto sign，再完成 PKCS#10 的公开格式适配；CAM 不能要求客户端上传私钥。

SCO/CAM 必须额外检查：

- CSR public SPKI 与 activation proof 使用的 WebCrypto key 一致。
- SAN URI namespace、subject/device binding、dedicated EKU、KeyUsage、TTL 和 tenant policy 一致。
- application-channel certificate 与现有 application-signing/native mTLS credential 不复用 SPKI 或 profile。
- issue/renew 绑定已认证调用方、tenant、operation、certificate profile、enrollment/rotation transaction、idempotency key 和 CSR thumbprint；revoke 没有 CSR，改为绑定调用方、profile、serial/thumbprint、reason 和 idempotency key。

证书签发后，SCO 先创建 pending `ApplicationChannelCredential`。activation proof
严格使用 [浏览器 WASM 应用层证书通道 Profile](10-browser-wasm-application-channel.md)
第 7 节的 domain-separated length-prefixed message，覆盖 tenant/subject/credential、
transaction、activation challenge、certificate/SPKI thumbprints、profile、
`activation_session_binding_id`、policy 和 issued/expires；ECDSA-SHA256 wire signature
固定 P1363 64 bytes。
浏览器必须在首次提交前持久化 pending non-extractable `CryptoKey`、exact CSR DER、
CSR/SPKI thumbprints 和 issue idempotency key；收到 issue 结果后先持久化 exact
certificate chain、activation challenge/transaction/idempotency data，再发 activation。
reload 后复用同一材料，不能重签随机 ECDSA CSR。SCO 验签后在同一事务/等价原子提交中完成
transaction/challenge consume、credential `pending -> active` 和 durable idempotency
result，并让 committed retry 返回同一 certificate/result；不能先消费再异步激活，
无法单事务时使用可恢复的 `reserved -> committed` 状态机。CAM 不进入每条 channel
record 的同步数据面。

## 5. Trust Bundle 与撤销传播

### 5.1 CAM 发布

每个 native mTLS trust bundle 包含：

- `profile`、`version`、root/intermediate certificates。
- `not_before`、`not_after`、overlap 和 minimum accepted version。
- revocation feed/CRL/OCSP endpoint、revocation version 和 next update。
- CAM 对 bundle metadata 的数字签名。

application-channel bundle 具有独立 `profile`、root/intermediate 集合、签名 metadata、
minimum version 和 revocation freshness；客户端 WASM/SDK 只能在本地初始锚或已信任
的分发签名验证后接受更新。不能通过 discovery 或普通 outer HTTPS 响应直接把任意
CA 加入客户端信任。普通 Web 中的初始锚只继承静态 origin 的代码分发信任；若要
防 outer Gateway 替换，必须由独立打包/扩展/企业策略提供 pinned manifest key。

### 5.2 Gateway 消费

- Nginx/APISIX 只从认证的 CAM 分发通道或受控配置系统加载 bundle，校验版本和签名后原子热更新。
- Gateway 对 native mTLS 只消费 native profile；application-channel terminator 对 `SCO-BROWSER-AC/1` 消费独立 profile，不能把二者的 `trust_bundle_version` 互相填充。
- 轮换期同时信任明确列出的旧/新 intermediate，超过 deadline 移除旧链。
- Gateway 可以缓存 CRL/OCSP/撤销 feed，但缓存 freshness 超过 policy 上限时 mTLS 路由 fail-closed 或进入明确的受限模式。
- 不在每个请求同步调用 CAM；使用签名 trust/revocation feed，避免 CAM 成为数据面单点。

### 5.3 SCO 消费

- SCO 持有 CAM 同源的 certificate metadata 和 revocation version，用于 credential 状态与证书 serial/thumbprint 绑定。
- Gateway 的“chain valid”只是预检结果；SCO 仍检查 credential 是否 active、是否属于当前 tenant/subject/session、是否已被本地或 CAM 撤销。
- 高风险操作要求 Gateway/SCO 持有未超过最大陈旧时间的 revocation feed/version；无法满足就 fail-closed。CAM status 查询只属于控制面/事件响应，不进入每请求数据面。

## 6. Nginx/APISIX 证书预检

### 6.1 mTLS 路由

预检分为 TLS handshake 和网关 access/auth phase：

1. TLS handshake：client certificate 是否由当前 CAM trust bundle 的受信链签发。
2. TLS handshake：certificate validity、签名算法、key strength、`clientAuth` EKU、必要 KeyUsage、TLS 版本和 cipher policy。
3. Access/auth phase：chain depth、issuer/profile、SAN namespace 与当前 virtual host/route tenant 约束。
4. Access/auth phase：检查可用的 CRL/OCSP/revocation cache，并记录 bundle/revocation version。

证书预检失败直接在 TLS/网关层拒绝，不创建 SCO session，也不进入 POTP/challenge 校验。

### 6.2 Web/非 mTLS 路由

只验证服务端 TLS，不要求 client certificate。Gateway 根据 route authentication profile 将请求交给 SCO，使用 WebCrypto P-256 application credential、session、OCRA/POTP/challenge 等应用层证明；不能因为没有 client certificate 就伪装成 mTLS 通过。静态 `js/css/wasm/png` 等 `public-static` 路由不进入 POTP 验证。

### 6.3 Web application-channel 路由

`browser-channel-request-protected` 仍先验证 outer HTTPS/WSS、WebSocket Origin、
session 和一次性 `channel-establish` challenge。Gateway 可以只做 opaque frame
转发；channel terminator/SCO 完成：

1. `SCO-BROWSER-AC/1` server/client certificate path、SAN/EKU、有效期和独立 revocation feed。
2. 同一 handshake transcript 的 server/client signature PoP、ephemeral ECDH、Finished 和 channel binding。
3. 每方向 AES-GCM record、AAD、sequence、阈值前 re-handshake、channel lifetime 和 revoke close。
4. 解密后的 inner RFC 9421/POTP/request challenge；outer frame hash 不能替代 inner content digest。
5. ClientFinished 后把 channel challenge CAS 和 active channel state 原子创建，再发送加密 `ChannelEstablished`；inner request 不重复消费该 challenge。

成功结果写入 `application_channel` context，绝不设置 `transport.mtls_verified`。若
channel terminator 或 application trust state 无法确认，route fail-closed，不回退到
普通 WebSocket、session-only 或 native mTLS 假状态。

## 7. Gateway 到 SCO 的可信证书上下文

Gateway 终止 mTLS 后，SCO 看不到原始 TLS peer。Gateway 必须删除客户端提交的所有 `X-SCO-*`、`X-Client-Cert*`、`SSL-Client-*`、`X-Forwarded-*` 同名字段，再通过内部 mTLS/签名 envelope 提供：

```json
{
  "gateway_id": "gw_01",
  "authentication_profile": "request-protected",
  "auth_policy_version": "auth-policy-42",
  "tenant_id": "tenant_a",
  "audience": "orders-api",
  "http_request": {
    "method": "POST",
    "authority": "api.example.com",
    "path": "/v1/orders",
    "query_component": "?status=open",
    "content_digest": "sha-256=:...:",
    "content_type": "application/json",
    "content_encoding": "identity"
  },
  "client_signature": {
    "signature_input": "...",
    "signature": "...",
    "key_id": "kid_123",
    "potp_context_id": "ptc_123",
    "potp_generation": 3,
    "seed_version": 3,
    "potp": "...",
    "challenge_id": "...",
    "challenge": "...",
    "time_step": 58765440
  },
  "tls": {
    "mtls_verified": true,
    "certificate_thumbprint": "sha256:...",
    "spki_thumbprint": "sha256:...",
    "serial": "...",
    "issuer_id": "cam-int-client-01",
    "uri_sans": ["sco://tenant_a/subjects/sub_123/devices/dev_456"],
    "not_after": "2026-08-08T12:00:00Z",
    "trust_bundle_version": "tb-client-42",
    "revocation_version": "rv-client-99"
  },
  "original_request_hash": "sha-256=:...:",
  "issued_at": "2026-08-07T12:00:00Z",
  "expires_at": "2026-08-07T12:00:05Z",
  "gateway_signature": "..."
}
```

SCO 只接受配置的 gateway identity，校验内部 mTLS、signed envelope、时间、tenant/audience/policy 和 `original_request_hash`。hash 只是 rewrite 前请求的绑定证明，不能替代 SCO 验签所需的 canonical method/authority/path/query/body digest 和客户端 signature input；v1 必须透明传递完整客户端 signature fields，由 SCO 最终验签。默认不通过普通 HTTP header 转发完整 PEM certificate；SCO 根据服务端 session 派生的 credential 和可信 thumbprint/serial 做一致性检查，避免 header 注入、编码和尺寸问题。

application-channel 请求另传 `channel_id`、transcript hash、record sequence、
application-channel certificate thumbprints、channel trust/revocation versions 和
inner request components。它们必须来自 channel terminator 的 verified state 或
内部 signed envelope，不能从客户端 `X-Client-Cert*`、`X-Channel-*` 或普通身份头读取。

## 8. SCO 深度验证顺序

通过 Gateway 预检后，SCO 按以下顺序验证：

1. 请求大小/格式/速率限制，以及 Gateway 内部 mTLS 和 attestation。
2. authentication profile、audience、auth policy version、trust bundle/revocation version 是否满足最低策略。
3. 使用 session token hash 查找 session；从服务端 session 派生 application credential、POTP context、generation 和 seed version。客户端字段只做一致性检查，不能选择对象或 KMS path。
4. 根据 session 派生的 application credential 取得 P-256 公钥；普通路由基于 rewrite 前 canonical request，browser channel 路由基于 channel terminator 提供的可信 inner canonical request，验证 RFC 9421 应用签名和对应 body digest。
5. 若是 mTLS profile，检查 Gateway 可信 peer metadata 与 session 绑定的独立 CAM mTLS credential、SAN/EKU/expiry/revocation 一致。
6. 若是 browser channel profile，检查 channel terminator 的 certificate/transcript/sequence/AEAD context、独立 application-channel credential、session/audience binding 和 revocation freshness；不能写入 native mTLS fields。
7. 检查服务端派生 POTP context 状态和 route binding，按 seed、challenge、time step 和 inner 请求上下文重算 OCRA/POTP，constant-time 比较。
8. 原子消费 inner request challenge、递增 context accepted count，并生成 seed rotation 状态；channel challenge 已在 handshake 最终确认时与 channel state 原子创建，不能在这里再次消费。
9. 返回 `authenticated/step-up/deny` 和最小认证上下文；业务授权在 SCO 之外执行。

Gateway 只做 outer TLS/mTLS 进入预检、原始请求捕获或 opaque channel 转发；SCO/terminator 是 application certificate、channel record、application signature、POTP、session 和 credential binding 的唯一最终认证方。两层不能把一个布尔验签结果互相替代。

## 9. 故障策略

| 故障 | 行为 |
| --- | --- |
| CAM issue/renew 不可用 | 新签发/续期返回 503；已有有效证书不受影响 |
| CAM revoke 不可用 | SCO 先本地持久标记 credential revoked 并立即拒绝；API 返回 `certificate_revocation_pending`，后台重试 CAM 和 feed 发布，不能恢复已阻断状态 |
| Gateway trust bundle 过期 | mTLS route fail-closed；不回退到仅 session/POTP |
| Gateway revocation cache 短暂过期 | 按认证 profile 的最大陈旧时间处理；高风险 route fail-closed |
| application-channel trust/revocation 过期或 channel state 不可用 | `browser-channel-request-protected` fail-closed；不回退到普通 WebSocket、session-only 或伪 mTLS |
| application-channel AEAD/transcript/sequence 失败 | 关闭 channel，拒绝 record 并记录审计/风险事件 |
| SCO certificate cache 失效 | 查询持久 credential/revocation feed；无法确认或 feed 超过 freshness 则 fail-closed |
| Gateway attestation 无效 | SCO 返回 `untrusted_proxy_context/gateway_attestation_invalid` |
| CAM root/intermediate 轮换异常 | 保留经过审批的 overlap；禁止客户端自行提供新 root 绕过 |

## 10. 推荐默认值

| 项目 | 默认 |
| --- | --- |
| CAM 网络入口 | 内部网络 + mTLS + service identity allowlist |
| CA 私钥 | HSM/KMS non-exportable key |
| client certificate | CAM 短期证书，P-256、`clientAuth` + `digitalSignature`，不含业务 role |
| browser application-channel certificate | 独立 CAM profile/intermediate、P-256、专用 EKU + `digitalSignature`，只用于 `SCO-BROWSER-AC/1` |
| application signing | 独立 P-256 ECDSA-SHA-256 credential，WebCrypto 兼容，P1363 raw 64 bytes |
| Gateway 预检 | chain、expiry、EKU/KeyUsage、SAN/profile、revocation cache |
| SCO 最终认证 | session-derived credential binding、P-256 signature、OCRA/POTP、challenge、session |
| trust bundle | CAM 签名、版本化、原子更新、旧新链受限 overlap |
| revocation | Gateway/SCO 签名 feed 短期缓存 + SCO 本地 revoked authority；超过 freshness fail-closed |
| 内部证书上下文 | Gateway mTLS + signed envelope；传递可信请求 components 和 thumbprint/serial/version |
