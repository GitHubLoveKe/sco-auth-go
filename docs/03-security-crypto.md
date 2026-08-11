# SCO 安全、密码学与威胁模型

## 1. 安全目标

SCO 的目标不是让请求带一个不可读字符串，而是保证：

1. 只有持有登记 P-256 私钥的一方才能生成有效的应用签名。
2. 只有持有有效 session-scoped POTP seed 且拥有对应服务端 challenge 的一方才能生成有效 OCRA response。
3. 两种 proof 只对指定 tenant、audience、session、HTTP 请求和短期 challenge 有效。
4. session、application credential、mTLS certificate、POTP context 和 user factor 可以独立撤销与轮换。
5. public static 资源不被认证链路拖累，受保护 API 不会因客户端缺少 header 而静默降级。
6. 认证失败和依赖故障不会被转换为 allow，安全事件可在不暴露秘密的前提下审计。

## 2. 威胁模型

### 2.1 保护对象

- 用户、服务账号、设备和租户身份。
- P-256 私钥、CAM mTLS 私钥、session/refresh token、POTP seed、user factor seed 和 recovery code。
- challenge 状态、请求 body、签名上下文和下游 authentication context。
- credential、session、context、factor 的撤销和轮换信息。
- 审计日志中的身份与操作轨迹。

### 2.2 对手能力与边界

攻击者可能：

- 窃取/猜测密码或 user factor，暴力登录、枚举账号。
- 复制合法请求、篡改 method/path/query/header/body，利用代理规范化差异重放。
- 窃取 session token、POTP seed、客户端配置或证书。
- 控制部分网络、反向代理、网关节点或某个下游服务。
- 并发提交同一 challenge，利用 KV 竞态、重试或缓存重复执行。
- 观察错误码、时间差、日志和指标，推断 credential/context 状态。
- 在浏览器中注入同源脚本，调用可用的 WebCrypto key。

不假设协议能抵抗完全控制的终端、浏览器 origin 或操作系统。该情形必须通过 CSP/隔离、撤销、重新 enrollment、设备隔离和风险策略止损。

## 3. 威胁与缓解措施

| 威胁 | 缓解措施 |
| --- | --- |
| 静态签名重放 | request route 使用一次性 server challenge；签名和 OCRA Q 同时绑定 method/path/query/body/audience/session。 |
| challenge 猜测 | 32-byte CSPRNG value、短 TTL、purpose 绑定和多维限流；ID 与 value 分离。 |
| challenge 并发消费 | 验证完成后原子 compare-and-set；同一 challenge 最多一次成功。 |
| OCRA profile 分歧 | 固定 OCRASuite、DataInput、Q 编码、完整 HMAC 输出和跨语言向量；不依赖默认库行为。 |
| 代理规范化差异 | RFC 9421 covered components、RFC 9530 message content digest、rewrite 前捕获、拒绝重复/歧义 header。 |
| session token 泄露 | TLS、浏览器 HttpOnly cookie/native secure store、服务端 token hash、签名/POTP 双 proof、idle/absolute TTL、撤销。 |
| session fixation | 每次登录创建新 session，不升级匿名或旧 session。 |
| P-256 私钥丢失/被盗 | non-extractable/hardware-backed store、credential 状态机、短期证书、轮换、撤销和恢复 enrollment。 |
| POTP seed 泄露 | seed 与 P-256 签名同时要求；KMS envelope、session/context 撤销、一次性 provision、禁止日志。 |
| user factor 泄露 | 独立 factor、purpose/resource/action 绑定、短期 step-up、失败锁定、rotation/recovery。 |
| cookie CSRF | Secure/HttpOnly/SameSite、same-origin route policy、state-changing 请求使用 CSRF token 和 Origin 校验。 |
| 浏览器 XSS | WebCrypto key 设为 non-extractable 只能降低导出风险，不能阻止脚本调用；必须使用独立 auth origin、严格 CSP、Trusted Types、依赖审计和短 session。 |
| 密码暴力 | IdentityProvider 负责密码哈希/策略；SCO 做 IP+账号+tenant+credential 限流、渐进延迟、锁定和告警。 |
| 账号枚举 | login/credential/factor 失败对外泛化；细节只进受控审计。 |
| mTLS 证书伪造 | CAM 私有 CA/HSM、clientAuth EKU、SAN namespace、短期证书、trust bundle 和撤销 feed；mTLS credential 与 application signing credential 独立绑定。 |
| 浏览器应用通道伪造 | 独立 application-channel certificate/profile、同一 transcript 的双向 PoP、临时 ECDH、Finished 和服务端 revocation 检查；不映射为 native mTLS。 |
| WASM/前端供应链替换 | Trusted Web Origin 模式明确把静态 origin 纳入信任边界；防 outer Gateway 替换时必须使用独立打包/扩展/策略 bootstrap 和 pinned manifest key。内容寻址、CSP、SBOM 或混淆本身不能抵抗同源替换。 |
| 内层密文重放/篡改 | 每通道临时 key、双向独立 AEAD key/IV、channel ID、单调 sequence、AAD、channel expiry/re-handshake 和现有 request challenge。 |
| 网关身份头伪造 | 清除客户端同名头；内部 mTLS/signed envelope；SCO 根据 credential 真相源最终校验。 |
| Redis/KMS/IdP 故障 | 受保护路由 fail-closed，明确最大陈旧时间和 503/504 映射。 |
| 网络重试重复业务 | SDK 区分幂等性；非幂等未知结果不自动重放；业务使用 idempotency key。 |
| 日志泄露 | 默认 redaction；禁止 token、seed、私钥、challenge 明文、原始签名和完整敏感 body。 |
| 配置降级 | 启动 schema/range/互斥校验；生产 profile 禁止 HTTP、关闭签名或跳过撤销。 |
| SDK/供应链篡改 | 依赖锁定、签名发布、SBOM、最小权限、密钥泄露扫描和安全更新机制。 |

## 4. 密码学基线

### 4.1 P-256 应用签名

- 首选 `ECDSA P-256 + SHA-256`，算法标识为 `ecdsa-p256-sha256`，因为浏览器 WebCrypto、Go 和主流平台均有成熟实现。
- RFC 9421 signature base 由 profile 的 covered components 决定；不得自行对 JSON 或完整 URL 做另一套 canonicalization。`@method` 保留原始大小写，`@query` 保留开头 `?`，不排序或 percent-decode。
- v1 传输签名为固定 64-byte IEEE P1363 `r || s`；Go/Java 等返回 DER 时必须在适配层明确转换，不能让每个 SDK 自行猜测。
- 服务端只接受 `ecdsa-p256-sha256` allowlist；Ed25519、RSA-PSS 等留作后续 profile，不能作为 v1 默认或动态降级选项。
- 摘要使用 SHA-256 或更强标准摘要；不使用 MD5、SHA-1 或自定义快速 hash。

浏览器 credential 保存的是 non-extractable `CryptoKey` 和公钥 metadata；X.509 mTLS certificate 是另一个 transport profile，不能把“公钥”或“证书 thumbprint”当成私钥证明。non-extractable 不阻止同源 XSS 调用 key；高保证场景使用 WebAuthn/passkey 或独立 auth origin/BFF。

可选 `SCO-BROWSER-AC/1` 的 application-channel certificate 是第三个独立用途域：
它的 ECDSA key 只签署握手 transcript，不直接执行 ECDH 或 AEAD。每个 channel 另生成
ephemeral P-256 ECDH key，通过 HKDF-SHA-256 派生方向隔离的 AES-256-GCM record keys。
证书链、SAN/EKU/KeyUsage、有效期、trust bundle version、revocation freshness、
session/audience binding 和双方 PoP 必须全部通过；客户端证书本身或客户端 WASM 的
验证结果不能成为服务端授权依据。

### 4.2 OCRA/POTP

- 使用 RFC 6287 OCRA-1/HMAC-SHA-256；设备 profile 固定为 `OCRA-1:HOTP-SHA256-0:QH64-T30S`。
- Q 由固定 typed field sequence 的 SHA-256 摘要生成；线路上用 64 个小写 hex 字符表示，进入 OCRA DataInput 前 hex-decode 为 32 bytes，再按 RFC 6287 右补零到 128 bytes。
- response 使用完整 32-byte HMAC，默认 base64url 无 padding 43 字符；不使用数字动态截断。
- `T30S` 只提供 time-step 语义；challenge TTL 和原子消费才负责一次性/重放控制。
- seed 每个 session context 独立生成，服务端 CSPRNG + KMS envelope 为首选；公开公钥 hash/salt 不能产生秘密。
- 每个新 session 的 login transaction 响应逻辑一次 provision seed；confirm/refresh/普通 API 不返回 seed。客户端和服务端分别使用安全存储；服务端解密权限与普通 session 查询隔离。
- P-256 signature 和 POTP 必须同时通过，除非 route policy 明确选择 `signed-only`；POTP 单独不能建立设备身份。

`Content-Digest` v1 只接受唯一 `sha-256` Structured Field member，输入是去除 transfer framing 后、Content-Encoding 解码前的 message content bytes；存在时必须同时覆盖 `content-type` 和 `content-encoding`。Gateway 不得在客户端验签前后重压缩或改写同一 content。

OCRA 第三方库可能对 `t=0`、Q hex 解码和历史 errata 处理不同，首版必须有原始字节 test vectors 和至少 Go/TypeScript 两个独立实现的互验。

### 4.3 随机数和派生

以下值必须来自操作系统或 HSM/KMS CSPRNG：

- P-256 私钥、challenge value、session token、refresh token、enrollment/provision ID。
- POTP seed、user factor seed、salt、recovery code 和服务端加密 nonce。

UUID、雪花 ID、时间戳和计数器可以作为索引/追踪标识，但不承担不可预测性。若使用 HKDF，必须保存 KMS key version、salt、context 和参数，且使用独立的 domain。

## 5. Credential 生命周期和存储

### 5.1 状态机

```text
pending -> active -> rotating -> active
   |         |          |
   +-------> revoked <---+
                         |
                       expired
```

- `pending`：key/CSR 已提交，但 proof、审批或 CAM activation 未完成。
- `active`：可按 route policy 使用。
- `rotating`：新旧 credential 在有限 overlap 内协作。
- `revoked`：不可恢复，只能重新 enrollment。
- `expired`：超过证书或 credential 有效期。

### 5.2 私钥存储

| 客户端 | 首选存储 | 禁止做法 |
| --- | --- | --- |
| 浏览器 | WebCrypto non-extractable key、受控 IndexedDB/worker | localStorage、URL、明文 cookie、普通 JSON |
| iOS/Android | Keychain/Keystore、硬件-backed key | SharedPreferences、日志、可导出备份 |
| 桌面端 | OS vault、TPM/Secure Enclave | 用户目录明文、命令行参数 |
| 服务间 SDK | KMS/HSM、workload identity、受限 secret store | 镜像内置私钥、长期明文环境变量、源码仓库 |

SDK 默认只暴露 `sign()` 和受控 HMAC/use 操作，不提供无条件的 `exportPrivateKey()` 或 `exportSeed()`。

### 5.3 丢失和恢复

1. 使用另一活跃 credential、user-POTP、外部 IdP 或管理员恢复完成强认证。
2. 撤销丢失 key、mTLS certificate、session 和相关 POTP context。
3. 客户端生成新 P-256 key，完成 enrollment、CAM issue 和 proof-of-possession。
4. 重新 login 创建新 session/context，并检查异常登录、IP、设备和权限变更；不补发旧 seed。

不允许“找回私钥”、把旧公钥改回数据库或把设备 POTP seed当作 user factor 恢复。

## 6. Session、Cookie 和时间

- session token 至少 256 bit 随机；服务端保存带域分离的 SHA-256/HMAC hash。
- 浏览器默认由同源 Gateway/BFF 设置 `__Host-`、`Secure; HttpOnly; SameSite=Lax/Strict` cookie，auth/API/IAM 不跨 host 发送；跨 origin 业务必须设计显式 token exchange。跨站状态变更使用 CSRF token、Origin/Referer 校验和严格 CORS；cookie 与 bearer 同时出现直接拒绝。
- `SCO-BROWSER-AC/1` 的 channel certificate key、P-256 application-signing key 和 POTP seed 分别存储；WASM 只接收公钥、非秘密 transcript bytes 和 WebCrypto 操作结果，不接收长期私钥或 seed raw bytes。WebSocket handshake 额外强制 Origin 和一次性 `channel-establish` challenge。
- native/service bearer 只保存在 Keychain/Keystore/KMS 等安全存储中，且请求仍需按 policy 提供 P-256/POTP proof。
- idle timeout 不能替代 absolute timeout；refresh token rotation 检测 reuse；撤销状态不能被过期缓存恢复。
- 服务器用同步墙上时钟处理协议时间和审计，用单调时钟处理本地间隔；challenge 返回 `server_time/time_step` 供 SDK 校准。

## 7. TLS 和 CAM mTLS

- 生产入口使用 TLS 1.2+、可信服务端证书和安全 cipher policy。
- CAM 管理 CA/HSM、client certificate profile、issue/renew/revoke 和 trust/revocation feed；SCO 作为 RA，不持有 CA 私钥。
- certificate 必须限制 `clientAuth`、KeyUsage、SAN namespace、issuer 和有效期；证书指纹只用于绑定/审计。
- application-channel certificate 必须使用独立 EKU/intermediate 和 `digitalSignature` profile；它在应用层发送，不能填充 native TLS peer metadata。server/client 都要对同一新鲜 transcript 做证书 PoP；record 使用 ephemeral ECDH + HKDF + AES-GCM，禁止静态证书 key 直接加密业务数据。
- TLS 在网关终止后，只有可信内部 mTLS/signed envelope 可以向 SCO 提供 peer certificate metadata、完整客户端 signature fields 和原始请求摘要；SCO 是最终 application proof 验证方。
- trust bundle/revocation cache 超过 policy freshness 时，高风险 mTLS route fail-closed；不能回退成 session-only 或 POTP-only。

## 8. 浏览器、SDK 和日志风险

- WebCrypto non-extractable 主要防止 key/seed 导出，不会使已执行的同源脚本失去调用权限；CSP、Trusted Types、依赖审计和 auth origin 隔离是必需控制。
- SDK 不自动接受 discovery 下发的任意 issuer、算法、endpoint 或 CA；只能在可信 issuer 和本地 allowlist 内协商。
- SDK/WASM 不自动接受 discovery 下发的任意 channel issuer、trust bundle、endpoint、suite 或 certificate profile；application-channel bundle 必须由本地锚或已信任的分发签名验证。普通网页若能被同源 XSS 完全改写，不能依靠 WASM 继续保持独立信任。
- 回调、日志、异常和 trace 必须清理 cookie、Authorization、POTP、challenge、签名、seed 和密码。
- 下游只接收稳定 subject/tenant/session/key/auth-level/policy claims，不透传原始证书、seed、签名或 roles 作为授权结论。

## 9. 限流、审计和隐私

至少按以下维度限流：

- login：IP、tenant、规范化账号、credential、设备。
- challenge：IP、session、subject、audience、purpose 和 endpoint。
- signature/POTP replay：credential、session、context、来源网络和 route。
- user-POTP：factor、subject、IP、purpose/resource/action。
- enrollment/rotation/recovery：subject、管理员、IP 和全局配额。

审计可记录 `request_id`、tenant、subject/kid/sid 的受控 ID、结果码、route profile、policy version、来源摘要、证书指纹摘要和 replay/rotation/revocation 事件。禁止记录密码、私钥、session/refresh token、POTP/user seed、recovery code、challenge 明文、原始签名、POTP response 和未经脱敏的 body。

## 10. 安全不变量与验证

- 没有有效 P-256 proof 和 route 所需的 OCRA/POTP，不能创建或刷新绑定 credential 的 session。
- challenge 只有在 purpose、tenant、audience、session、kid、context 和请求摘要完全匹配时才能消费。
- 任意 challenge 在并发环境最多成功一次。
- revoked/expired credential、session、context、factor 不能因缓存或错误重试恢复为 active。
- 未认证的客户端头不能决定 subject、tenant、auth level、roles 或授权结论。
- 生产配置不能静默降级到 HTTP、关闭签名、跳过 body digest 或绕过撤销。
- `browser-channel-request-protected` 不能静默降级到普通 WebSocket、明文 inner payload、session-only 或伪造的 `mtls_verified`；channel/record/trust/revocation 任一状态无法确认时 fail-closed。

核心首版发布前至少完成：OCRA/P-256 跨语言向量、challenge 并发/重放、canonicalization、session fixation/refresh reuse、POTP rotation、Redis/KMS/IdP 故障 fail-closed 和外部安全评审。启用对应可选 profile 的发布再强制完成 user-POTP、mTLS CA/SAN/EKU/撤销，或浏览器 application-channel handshake/record/证书轮换向量、WASM 供应链和 opaque Gateway 转发测试。
