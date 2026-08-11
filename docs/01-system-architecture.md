# SCO 总体架构设计

## 1. 设计基线

SCO 是面向 API、客户端 SDK 和网关的认证组件，负责证明“谁持有哪个 credential、以哪个 session、向哪个 audience 发起了什么请求”，并输出可验证的 authentication context。资源、动作、角色和数据权限不属于 SCO 核心，由网关、业务服务或独立 PDP 决定。

### 1.1 v1 默认安全参数

| 项目 | 基线 |
| --- | --- |
| 外部传输 | TLS 1.2 及以上，优先 TLS 1.3；生产禁用明文 HTTP |
| 应用签名 | ECDSA P-256 + SHA-256；WebCrypto 兼容；RFC 9421 |
| 应用签名编码 | IEEE P1363 `r || s`，固定 64 bytes；禁止 DER/P1363 混用 |
| mTLS | native/service 和受控企业设备可选；证书由 CAM 管理；公网浏览器默认不要求 |
| 浏览器应用通道 | 可选 `SCO-BROWSER-AC/1`；原生 HTTPS/WSS + 独立应用证书 + ephemeral ECDH + AES-GCM；不等同于 mTLS |
| challenge | 32 bytes CSPRNG value，推荐 TTL 45 秒，成功后原子消费 |
| POTP | `SCO-POTP-OCRA/1`，OCRA-1/HMAC-SHA-256，完整 response base64url 43 字符 |
| POTP 适用范围 | 静态资源免认证；受保护 `/api/**`、`/auth/**`、`/iam/**` 默认需要 |
| seed | 每个新 session 的 login transaction 响应逻辑一次下发；32 bytes；KMS envelope encryption |
| seed 粒度 | 每个登录 session 一个 POTP context；rotation 产生新 generation |
| session | 浏览器 `Secure; HttpOnly` opaque cookie；native/service 使用安全存储 bearer |
| user factor | 独立 `SCO-USER-OCRA/1` 长字符串 challenge-response，不使用 6/8 位 TOTP |
| 失败策略 | session/KMS/credential/IdP/policy 等依赖无法验证时受保护路由 fail-closed |

### 1.2 认证 profile

| profile | 用途 | 认证要求 |
| --- | --- | --- |
| `public-static` | `js/css/wasm/png`、字体、favicon 等公开内容 | 仅 TLS，无 session/POTP/应用签名 |
| `login-bootstrap` | 登录、新 session seed provision 和恢复入口 | login challenge + P-256 key proof + primary identity；按策略 user-POTP |
| `initial-enrollment` | 首个 application credential/CSR | primary identity + enrollment transaction/invite/admin approval + 新 key PoP |
| `challenge-issue` | 获取 request/step-up/rotation challenge | session + CSRF/Origin + 限流；不要求目标 challenge/POTP |
| `channel-bootstrap` | channel challenge、WebSocket Upgrade 和内层握手 | outer TLS + active session + CSRF/Origin + 一次性 channel challenge；不自依赖已有 channel |
| `signed-only` | 显式批准的低风险幂等读取 | session + 一次性 challenge + P-256 签名，不含 POTP |
| `request-protected` | API、认证和 IAM 数据面 | session + P-256 签名 + OCRA/POTP + request challenge |
| `mtls-request-protected` | 服务间、企业设备、高风险入口 | `request-protected` + CAM mTLS 和撤销检查 |
| `browser-channel-request-protected` | 浏览器端到端应用通道 API | `request-protected` + `SCO-BROWSER-AC/1` 双向证书 PoP 和内层 AEAD |

profile 由服务端 route policy 决定，客户端不能通过省略头部自行降级。challenge、initial enrollment、login、seed confirm、channel establish、logout、rotation 等控制面接口虽然位于 `/auth`，但按 purpose 使用 bootstrap/challenge-issue/channel-bootstrap/step-up 语义，不要求尚未建立的 proof。

## 2. 领域模型

对象分开管理；session 可以保存关联引用和短期快照，但不把长期秘密直接塞进一个 token 或普通 session hash。

| 对象 | 作用 | 关键字段 | 生命周期 |
| --- | --- | --- | --- |
| `Tenant` | 隔离组织、身份源和策略 | `tenant_id`、状态、策略版本 | 长期 |
| `Subject` | 用户、服务账号或工作负载 | `subject_id`、provider、external subject、状态 | 长期 |
| `Credential` | 应用签名公钥和可选证书绑定 | `kid`、SPKI/JWK、thumbprint、算法、状态、过期时间 | 可轮换、可撤销 |
| `ClientCertificate` | CAM 签发的 mTLS 证书元数据 | serial、issuer、SAN、EKU、trust/revocation version | 可续期、可撤销 |
| `ApplicationChannelCredential` | CAM 签发的浏览器应用通道证书 | credential ID、SPKI、serial、SAN/EKU、profile、状态、trust/revocation version | 可续期、可撤销 |
| `ApplicationChannel` | 证书认证的短期内层加密通道 | channel ID、session/certificate/audience 绑定、transcript hash、sequence、expiry | 短期、可关闭、阈值前重建 |
| `Session` | 会话生命周期和策略上下文 | token hash、session key、subject、credential/context 引用、idle/absolute expiry、版本 | 短期 |
| `Challenge` | login/request/step-up 等一次性上下文 | value hash、purpose、绑定字段、TTL、消费状态 | 一次性 |
| `DynamicTokenContext` | session-scoped POTP seed 和 generation | POTP context ID、session key、credential、KMS ref、seed version、状态、计数 | 可轮换、可撤销 |
| `UserPotpFactor` | 独立用户长字符串因子 | factor ID、加密 seed、generation、失败计数、锁定、状态 | 可轮换、可撤销 |
| `IdentityProvider` | 外部身份验证适配器 | provider ID、协议、断言映射和状态 | 配置化 |
| `Policy` | route、算法、TTL、step-up 和传输约束 | 版本化 profile 和 allowlist | 版本化 |
| `AuditEvent` | 安全审计和链路关联 | request ID、主体、结果、版本、来源摘要 | 持久 |

### 2.1 Credential 与证书

浏览器默认的 WebCrypto P-256 公钥是 application-signing credential，不是 X.509 证书；服务端保存 SPKI/JWK thumbprint，并通过 proof-of-possession 绑定到 subject。native/service 的 CAM client certificate 是独立 transport credential；可选 `SCO-BROWSER-AC/1` 再使用独立的 application-channel certificate。三种 credential 不复用 SPKI。

SCO 维护 `signing_credential -> application_channel_credential/mtls_credential -> subject/device` 绑定和撤销级联策略。证书指纹、SAN 和设备名称只用于绑定、审计和策略，不直接等同于业务权限。`ApplicationChannelCredential` 不能写入 native `ClientCertificate` 或 `mtls_cert_thumbprint` 字段。

### 2.2 Subject 与身份源

一个 subject 可以拥有多个设备和多个 active credential；一个 credential 默认只绑定一个 subject。`IdentityProvider` 只输出已验证的身份断言，SCO 负责把外部 subject 映射为内部 subject；SCO 不把 LDAP 密码、OIDC client secret 或用户 access token 复制到 session。

## 3. 逻辑组件

```text
                          +----------------------+
                          | IdentityProvider      |
                          | local / LDAP / OIDC   |
                          +-----------+----------+
                                      |
                                      v
+-------------+       +-------------+-------------+       +----------------+
| Client SDK  | TLS   | SCO Auth Service           | mTLS  | CAM / CA / HSM  |
| Web/Native  +------>+ identity + policy + proof  +------>+ cert lifecycle  |
+------+------+       +------+---------+----------+       +----------------+
       |                       |         |
       | P-256 signature       |         +------------------+
       | OCRA/POTP             v                            v
       v                +------+-------+              +-----+--------+
+------+-------+        | Session/     |              | SQL/Metadata  |
| Edge Gateway |------->| Challenge KV |              | Credential    |
| Nginx/APISIX|  PEP   | Redis/HA     |              | Policy/Audit  |
+------+-------+        +------+-------+              +--------------+
       |                       |
       v                       v
 Downstream APIs          KMS / secret store
```

### 3.1 Client SDK

- 通过 `KeyStore` 生成或加载不可导出的 P-256 key，并管理公钥/credential metadata。
- 获取与实际请求绑定的 challenge，调用 `DynamicTokenProvider` 生成 OCRA/POTP response。
- 使用 RFC 9421 对完全相同的 HTTP method、authority、path、query、body digest 和认证字段签名。
- 在每个新 session 的 login transaction 响应中接收 seed，写入 WebCrypto、Keychain、Keystore、TPM 或 KMS-backed store，并完成 seed-confirm。
- 处理 session cookie/bearer、refresh、logout、rotation 和安全重试；未知提交结果不盲目重放非幂等请求。
- 通过 `IdentityProvider`/credential callback 接收一次性认证输入，不长期保存密码。
- 可选浏览器 channel adapter 使用 WASM 处理固定编码、X.509 profile 和 record 状态机，以 WebCrypto non-extractable `CryptoKey` 对象完成证书 PoP、ephemeral ECDH、HKDF 和 AEAD；长期私钥和 seed 不进入 WASM linear memory。

### 3.2 SCO Auth Service

- 处理 discovery、login/bootstrap、身份源适配、credential enrollment、session、challenge、POTP、user factor、rotation 和撤销。
- 验证 P-256 公钥签名、OCRA/POTP、session、证书链/绑定、可信 gateway envelope 和 route policy。
- 对 `browser-channel-request-protected` 终止或调用专用 terminator 验证 `SCO-BROWSER-AC/1` handshake/record，再对解密后的 inner request 执行现有 request proof。
- 通过 RA 契约调用 CAM，不持有 CA 签发私钥。
- 返回最小 authentication context，记录不泄露秘密的审计事件；不执行业务资源授权。

### 3.3 Edge Gateway（PEP）

- 终止外部 TLS/mTLS，使用 CAM trust bundle 预检链、SAN、EKU、有效期和撤销 freshness；受控 Gateway 属于 v1 seed 传输信任边界。
- 在 rewrite 前捕获实际 RFC 9421 components 和 RFC 9530 message content digest，通过内部 mTLS + signed envelope 调用 SCO；SCO 始终执行客户端签名/POTP 最终验证。
- 删除客户端伪造的 `X-SCO-*`、`X-Forwarded-*` 和证书头，只注入来自可信内部响应的白名单身份上下文。
- 按 route policy 对静态资源、signed-only、request-protected 和 mTLS profile 做 enforcement；不能把认证结果错误缓存成永久 allow。
- 对 opaque application-channel 模式只检查 outer TLS、Origin、endpoint、frame size/rate 和 route，原样转发密文 frame；不能伪造 inner certificate/channel metadata 或继续假设可以读取 inner body。
- 资源、动作和角色交给外部授权层，不在网关复制 SCO 的 seed 或认证规则。

### 3.4 CAM（CA Manager）

- 管理 CA/HSM、certificate profile、issue、renew、revoke、trust bundle、CRL/OCSP/revocation feed 和审计。
- 只允许 SCO/受控管理员通过内部 mTLS 和 service identity 调用。
- 发布版本化、签名的 trust/revocation feed；不进入普通 API 请求数据面。
- 不接收用户密码、session、POTP seed 或客户端私钥。
- 为 native mTLS client、browser application-channel client 和 application-channel server 使用独立 certificate profile/intermediate/EKU，防止跨协议接受。

### 3.5 存储层

- **持久库**：Subject、IdentityProvider binding、Credential、ClientCertificate、ApplicationChannelCredential、Policy、context 元数据、UserPotpFactor 元数据和审计索引。
- **Redis/等价 KV**：session index/metadata、challenge、短期 ApplicationChannel state/sequence、原子消费状态、限流和短期撤销缓存。
- **KMS/HSM**：POTP/user factor seed envelope key、服务端签名密钥和高价值加密材料。
- **拆分部署**：seed ciphertext/ref 可放独立 context store；session 只保留 context ID/version，读取顺序和权限不变。

## 4. 信任边界

### 4.1 客户端到边缘

TLS 保护传输。浏览器通过同源 Gateway/BFF 访问 auth、API 和 IAM，session cookie 不跨 host。WebCrypto non-extractable key 只能降低导出风险，同源 XSS 仍可能调用签名/HMAC 并携带 HttpOnly cookie；必须配合隔离 auth 代码、CSP、Trusted Types、严格依赖治理、CSRF 和 CORS。真正高保证设备后续采用 WebAuthn/passkey/硬件 attestation profile。

可选 `SCO-BROWSER-AC/1` 在该 TLS 边界内增加 certificate-authenticated AEAD channel，但不替代原生 HTTPS、cookie/Origin/CSRF 或 XSS 控制。WASM 可提高协议封装和逆向成本，不能保护被同源恶意代码调用的 WebCrypto key；若 outer Gateway 还能替换 HTML/JS/WASM/trust bundle，它也能替换应用通道的信任锚，必须由独立代码分发信任解决。

### 4.2 边缘到 SCO

生产必须使用内部 mTLS 和 gateway service identity。网关提供的证书和请求元数据必须来自实际连接和 rewrite 前请求，不能直接信任客户端同名头。内部 envelope 要有短 TTL、受众绑定、签名或 mTLS 通道绑定。

### 4.3 SCO 到 KMS、存储和身份源

使用最小权限、加密连接、明确超时和审计。读取 seed 的权限与普通 session 查询权限分离；KMS、KV、IdP、policy 等无法可靠验证时，受保护路由 fail-closed。

## 5. 控制面和数据面

### 5.1 控制面

- discovery、login/bootstrap、primary identity、credential enrollment/rotation/revoke。
- session 创建/refresh/logout 和批量撤销。
- seed provision/confirm/rotation、user-POTP enrollment/verify/recovery。
- CAM 调用、策略发布和安全审计。
- application-channel credential enrollment/activation/rotation/revoke、channel challenge 和 trust bundle 发布。

### 5.2 数据面

- 根据 cookie 或 bearer token hash 找到 session key；同时出现两种 session credential 时拒绝。
- 从 session 服务端状态派生 credential、POTP context、generation、seed version 和 auth policy version；客户端字段只做一致性检查。
- 查找 credential 公钥，验证 RFC 9421 P-256 签名。
- 按 route policy 决定是否读取 session-scoped POTP context，解封装 seed，验证 OCRA response。
- 原子消费 challenge，输出最小 authentication context。
- `browser-channel-request-protected` 先验证 channel transcript/certificate/sequence/AEAD，再从可信 channel state 派生 session、credential 和 audience，对解密后的 inner request 执行上述签名、POTP 和 challenge 验证。

控制面和数据面可以先部署为一个无状态服务，但 API、权限、KMS 访问和扩容指标要分开，避免高频验证拖垮 seed/证书管理。

## 6. Session 设计

### 6.1 推荐字段

```text
sid
session_key
token_hash
tenant_id
subject_id
credential_id
kid
public_key_ref
mtls_cert_thumbprint (optional)
application_channel_credential_id (optional)
potp_context_id
potp_generation
seed_version
auth_level
issued_at
last_seen_at
idle_expires_at
absolute_expires_at
session_version
status
auth_policy_version
```

`session_key` 是服务端内部 opaque key，不由客户端选择，也不等于 cookie/bearer 原文。seed 通过服务端 session 中的 `potp_context_id + potp_generation + seed_version` 引用到加密子记录或独立 context store；请求提交的同名字段不能选择读取路径。

### 6.2 生命周期规则

- 登录成功总是创建新 session，绝不升级匿名 session，防止 fixation。
- 成功请求可以延长 idle expiry，但不能超过 absolute expiry；续期写入有最小间隔。
- refresh 原子轮换 token；旧 token 进入 reuse detection，发现重复使用则撤销 token family。
- credential、POTP context、user-POTP factor、密码/外部身份状态变化可独立撤销关联 session。
- session token、seed、私钥不出现在 URL、日志、错误详情或下游身份头。

### 6.3 初始建议值

普通 API idle 30 分钟、absolute 8 小时；管理入口 idle 10 分钟；request challenge TTL 45 秒；user step-up challenge TTL 90 秒。数值是可审计的 policy 默认值，不允许调用方通过 discovery 或普通请求任意放宽。

## 7. 可用性和交付边界

- challenge consume、session refresh、POTP context rotation、user factor challenge 和撤销更新必须有原子语义。
- Redis/KMS/credential/policy/IdP 故障时受保护路由拒绝或返回 503；不得 fail-open。
- revocation feed 可短期缓存，但必须有最大陈旧时间；高风险 mTLS 和 application-channel 入口可要求最新版本。
- MVP：initial enrollment、P-256、OCRA/POTP、session cookie、账号/外部身份 SPI、CAM capability/fake adapter 边界、网关 verify 契约和最小 SDK；真实 CAM issue/renew/revoke 不阻塞核心闭环，除非 Gate A 确认为首批硬需求。
- 后续：OIDC/LDAP 具体适配器、低风险 signed-only 性能 profile、`SCO-BROWSER-AC/1` 可选实现、WebAuthn/passkey、浏览器托管 mTLS、多区域和高性能 challenge 预取。

## 8. 成功标准

- 每个受保护请求可追溯到 `request_id + tenant + subject + sid + kid + potp_context_id + auth_policy_version`；启用应用通道时再包含可信 `channel_id + application_channel_credential_id + record_sequence`。
- 同一 challenge 在并发环境最多成功一次；重放返回稳定业务码并产生审计事件。
- 公开静态资源不依赖 session/POTP，受保护 API 不能通过客户端配置静默降级。
- credential、session、POTP context 和 user factor 均可独立撤销、轮换和恢复；启用 application channel 时，其 certificate/channel 也满足独立生命周期要求。
- 网关代理改写、body 变化、错误证书和伪造身份头都会被发现并拒绝。
