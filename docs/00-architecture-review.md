# SCO 架构评审与设计决策

## 1. 文档定位

本文把 `sco架构.md` 的原始设想整理为一组可实现、可测试、可演进的设计基线，并记录本轮对十项问题的结论。仓库仍处于方案设计阶段，没有需要兼容的线上接口；在实现前，本文的参数、profile 和状态机仍需经过安全评审并固化到版本化安全参数表、OpenAPI、schema 和跨语言 test vectors。

规范优先级为：已评审的版本化安全参数表/OpenAPI/schema/test vectors > 本文的冻结决策 > 专题说明文档 > 根目录历史草案。`TODO.md` 只描述交付状态，不单独定义协议；CI 应检查所有说明文档与机器可读规范一致。

## 2. 目标与边界

### 2.1 目标

- 为浏览器、移动端、桌面端和服务间调用提供统一的凭据证明、动态请求证明和会话能力。
- 把受保护请求绑定到明确的 tenant、subject、credential、session、audience 和 HTTP 内容。
- 按路由风险等级选择认证 profile，避免给公开静态资源增加无意义的认证开销。
- 支持 Nginx、APISIX 等网关作为 PEP，SCO Auth 作为统一认证验证点。
- 提供可审计、可撤销、可轮换的 credential、POTP context、user factor 和 session 生命周期。

### 2.2 非目标

- SCO 不替代企业目录、完整的授权/PDP、风控系统或 CAM/CA。
- SCO 不保存客户端应用签名私钥或 mTLS 私钥，也不承诺在客户端运行环境完全失陷后继续保护身份。
- SCO 不发明新的密码学原语；POTP 使用 RFC 6287 OCRA-1 计算内核，HTTP 签名使用 RFC 9421。
- 生产不支持明文 HTTP。浏览器原生 mTLS 不作为公网 Web 的默认要求；可选的浏览器应用层证书通道必须使用独立 profile，不能冒充原生 mTLS。

## 3. 对原始草案的评审结论

| 草案设想 | 结论 | 修正后的基线 |
| --- | --- | --- |
| 客户端生成密钥对 | 保留 | 默认生成 WebCrypto 兼容的 P-256 密钥；私钥进入不可导出或平台硬件安全存储。 |
| 登录携带公钥并签名 | 部分保留 | 服务端先发 login challenge；已有 key 必须匹配登记记录，新 key 必须走 enrollment 和 proof-of-possession。 |
| 公钥 hash 加 salt 生成 seed | 否决 | 公钥和 salt 不是秘密；首选服务端 CSPRNG + KMS envelope encryption。 |
| OTP、nonce、私钥签名组合 | 保留并分层 | OCRA/POTP 负责共享秘密的动态 proof，P-256 签名负责非对称持有证明，challenge 状态负责一次性消费。 |
| 雪花算法生成 nonce | 否决 | 使用至少 128 bit、推荐 256 bit 的 CSPRNG challenge value；可另用 opaque ID 做索引。 |
| 每个 seed 重叠 1~2 个周期 | 限制保留 | POTP 以 session context/generation 轮换，新 context 首次成功后撤销旧 context；不把 TOTP 窗口规则套到 POTP。 |
| 所有请求都带 POTP | 调整 | 静态资源免认证；`/api/**`、`/auth/**`、`/iam/**` 的受保护路由默认要求 POTP，低风险例外必须由 route policy 显式声明。 |
| 浏览器也使用 mTLS 证书 | 否决为默认 | 浏览器使用 WebCrypto P-256 应用凭据；企业托管浏览器可另行启用 mTLS profile。 |
| session 保存所有秘密 | 调整 | v1 按 session 创建 POTP context，但 session 只保存元数据和引用；seed 以加密子键或独立 context store 保存。 |

## 4. 本轮确认的设计决策

以下结论来自本轮需求输入，作为 v1 的建议冻结基线；“冻结”不代表已经实现，仍要在实现前由安全评审签字并生成测试向量。

### 4.1 POTP 名称与规范关系

- `POTP` 是 SCO 的产品能力名称，不宣称存在一个可直接互操作的通用 POTP RFC。
- v1 wire profile 定为 `SCO-POTP-OCRA/1`，计算内核采用 RFC 6287 OCRA-1。
- 设备请求默认 suite 为 `OCRA-1:HOTP-SHA256-0:QH64-T30S`：完整 HMAC-SHA-256，不做十进制截断；Q 在线路上是请求上下文 SHA-256 的 64 个小写 hex 字符，进入 OCRA DataInput 前必须 hex-decode 为 32 bytes，再按 RFC 6287 右补零到 128 bytes；T 为 30 秒时间步。
- RFC 6287 是 Informational 文档，且不同实现对完整 HMAC、Q 的编码和历史 errata 可能处理不同。SCO 必须固定字节级映射、生成自有 test vectors，并把 suite/profile 一起写入 discovery；不能只写“OCRA compatible”。
- OCRA 只定义共享密钥计算，不定义 HTTP canonicalization、session 生命周期、路由要求、challenge TTL 或原子消费；这些属于 SCO profile。

### 4.2 路由分级

| route profile | 典型范围 | 要求 |
| --- | --- | --- |
| `public-static` | `*.js`、`*.css`、`*.wasm`、`*.png`、字体和公开 favicon | 仅服务端 TLS；不要求 session、签名或 POTP，不从这些响应建立认证状态。 |
| `login-bootstrap` | 登录、匿名 login challenge、新 session seed 返回 | TLS + login challenge + P-256 key proof + primary identity；按策略再要求 user-POTP；没有既有 POTP 时不能自依赖。 |
| `initial-enrollment` | 首个 application credential/CSR 登记 | primary identity + 一次性 enrollment transaction/invite/admin approval + 新 key PoP；不要求已有 credential。 |
| `challenge-issue` | 已登录用户获取 request/step-up/rotation challenge | 有效 session + CSRF/Origin 校验 + 限流；不要求尚未签发的目标 challenge 或目标 POTP。 |
| `channel-bootstrap` | 获取 channel challenge、WebSocket Upgrade 和 application-channel 握手 | 原生 TLS + active session + CSRF/Origin + 一次性 channel challenge；不能要求尚未建立的 channel。 |
| `signed-only` | 明确列出的低风险、幂等、非敏感读取 | session + 一次性 challenge + P-256 HTTP signature；不带 POTP，但不能接受静态可重放签名。 |
| `request-protected` | `/api/**`、受保护的 `/auth/**`、`/iam/**` | session + P-256 HTTP signature + `SCO-POTP-OCRA/1` + challenge；必要时叠加 mTLS 和 step-up。 |
| `mtls-request-protected` | 服务间、企业设备和高风险管理入口 | 上述请求证明 + CAM 信任链的 mTLS；mTLS 不能替代应用签名和 challenge。 |
| `browser-channel-request-protected` | 需要浏览器端端到端应用通道的 API | `request-protected` + `SCO-BROWSER-AC/1` 证书握手和内层 AEAD；不设置 `mtls_verified`。 |

客户端不能通过省略头部协商降级；服务端根据 host、route、tenant 和版本化 policy 决定 profile。challenge 响应返回服务端选定的 profile/policy version，客户端只回显并纳入签名。`/auth` 下的 challenge、enrollment、login、seed confirm、channel establish 和 recovery 使用各自 bootstrap profile，不能机械地套用已登录数据面规则。

### 4.3 Seed 下发与安全存储

- 每个创建新 session 的成功 login transaction 都创建独立 POTP context，并在该 transaction 的响应中逻辑一次下发 seed；不是“账号一生只下发一次”。响应必须 `Cache-Control: no-store`，不得进入 URL、cookie、日志、trace 或错误详情。
- login 使用 `login_transaction_id + Idempotency-Key + kid` 固定结果；pending TTL 内的安全重试只能返回同一 transaction 结果，确认超时后 session/context 一并撤销并重新登录。refresh、普通 API、已有 session 内 re-auth 和 seed confirm 不返回 seed，也不存在读取旧 seed 的补发接口。
- v1 将受控 TLS 终止 Gateway 纳入 seed 信任边界，要求禁用缓存/日志并使用内部 mTLS；不允许 Gateway 看到 seed 的部署必须把 seed 响应直通到 SCO。HPKE 和浏览器应用层证书通道都需要独立的 recipient/key/certificate profile，不能直接复用 P-256 signing key；它们不改变浏览器原生 TLS 的信任边界。
- 服务端首选 CSPRNG 生成 32 字节 seed，并用 KMS envelope encryption 保护。确定性派生只能使用 KMS/HSM 强密钥和完整域分离，不能使用 `hash(public_key || salt)`。
- 原生/服务 SDK 使用 Keychain、Keystore、TPM、KMS 等安全存储；浏览器使用 WebCrypto non-extractable `CryptoKey` 和受控 IndexedDB。不可导出不等于 XSS 不能调用密钥，浏览器仍必须使用独立认证 origin、CSP、Trusted Types、严格 CSRF/CORS 和依赖审计。

### 4.4 用户二次因子

- 首版不采用 6/8 位 TOTP；定义独立的 `SCO-USER-OCRA/1` 长字符串 challenge-response profile。
- user factor 使用独立随机 seed、factor ID、generation、失败计数、锁定和撤销状态；不与设备 POTP 共用 seed、context、计数器或 KMS 域。
- 响应默认使用完整 HMAC-SHA-256 的 base64url 无 padding 表示（43 字符），由认证器/SDK 生成并提交，不要求用户记忆。若产品要求人工输入，必须另做可用性、无障碍和恢复评审。
- 成功后只签发绑定 `sid + purpose + resource + action + expiry` 的一次性 step-up token；不能把一次 user-POTP 验证永久提升为全局 session 权限。

### 4.5 身份源与 SDK 扩展点

SCO 核心定义 `IdentityProvider` SPI，输入登录上下文，输出经过验证的 subject、tenant、provider、authentication time 和 assurance level。首版只要求完成契约、错误语义和一个测试适配器，具体适配器可按部署提供：

- 本地账号密码（密码哈希和锁定策略由专用 identity store 负责）。
- LDAP/AD 等企业目录（SCO 不保存目录密码）。
- OIDC/OAuth 接入；认证必须使用 OIDC 的 ID token/userinfo 或受信 introspection，不能把裸 OAuth access token 当作用户身份。

SDK 通过 callback/provider 接收一次性 primary authentication 结果，不把某一种账号体系写死，也不在配置中长期保存密码。

### 4.6 签名算法与 credential profile

- v1 默认 `ECDSA P-256 + SHA-256`，采用 WebCrypto 可生成和使用的密钥类型。
- HTTP Message Signature 使用 RFC 9421 和算法标识 `ecdsa-p256-sha256`；RFC 9421 生成 signature base，只有签名值固定为 64 字节 IEEE P1363 `r || s`，再通过 Structured Field byte sequence 传输。禁止把 signature base 称为 P1363，也禁止 DER/P1363 混用。
- Ed25519 可作为后续 profile，不进入 v1 默认 allowlist；所有实现必须拒绝未声明算法和曲线。
- 浏览器的 P-256 application credential 不是 X.509 mTLS 证书。v1 对 native/service 也默认使用独立的 application signing credential 和 CAM mTLS credential，并维护 `signing_credential -> mtls_credential -> subject/device` 绑定；同 SPKI 复用仅作为后续明确 profile，不是默认行为。

### 4.7 Session 与 POTP context 粒度

- 浏览器默认使用同源 Gateway/BFF 设置的 `__Host-`、`Secure; HttpOnly; SameSite=Lax/Strict` opaque cookie；auth、API 和 IAM 在同一 browser origin 下路由。跨 origin 部署必须设计 token exchange，不发送该 cookie。原生和服务 SDK 只使用安全存储 bearer；同时出现 cookie 与 bearer 直接按 ambiguous request 拒绝。
- v1 每个登录 session 创建一个 POTP context。refresh token rotation 不自动新建 seed；credential rotation、session 重建、风险事件或显式 rotation 才产生新 generation。
- session 元数据包含 subject、公钥/credential 引用、seed version 和 context 引用；seed 不以明文放在 session 记录中。
- MVP 可以把相关记录放在同一个 session 命名空间下：`session metadata`、`potp:{generation}` 加密子键和独立 challenge key。生产部署可以把 credential 公钥放持久库、seed ciphertext/ref 放 KMS/context store、session 只保留引用，不改变协议语义。
- 验证顺序是“token hash/session key -> session metadata -> 服务端派生 credential/context/generation -> public key/signature -> context metadata -> 解密 seed -> OCRA/POTP -> challenge 原子消费”。客户端提供的 `sid`、`kid`、context ID、generation 或 seed version 只做一致性检查，不能决定 KV/KMS 读取路径。

### 4.8 CAM、mTLS 和 TLS 终止

- CAM 模块是 CA/HSM、证书 profile、issue/renew/revoke、trust bundle、CRL/OCSP/revocation feed 的唯一维护方；CAM 不接收用户密码、session 或 POTP seed，也不做业务授权。
- SCO 是 RA：负责用户/设备授权、CSR proof、credential 绑定和 CAM 调用；客户端在本地生成私钥，私钥永不上传。
- native/service 客户端可内置或配置 CAM 的**公有** trust bundle；这不是把 CA 私钥带到客户端，也不允许客户端通过请求指定任意 CA。浏览器公网场景默认不启用 mTLS；企业托管浏览器另行由 MDM/浏览器 profile 安装客户端证书。
- 外部 TLS/mTLS 可在 Nginx/APISIX 终止。网关使用 CAM trust bundle 做预检，再经内部 mTLS 和签名 envelope 把可信证书上下文及 rewrite 前请求摘要交给 SCO；SCO 做最终 credential、签名、POTP、session 校验。
- SDK 负责生成新 key/CSR、按 CAM 证书有效期提前发起轮换；CAM 负责签发和撤销，SCO 负责绑定/激活和 session 影响，网关负责 trust/revocation feed 热更新。旧证书只允许受控的短暂 overlap。

### 4.9 浏览器 WASM 应用层证书通道（可选 profile）

- `SCO-BROWSER-AC/1` 是叠加在原生 HTTPS 之上的应用层通道协议。浏览器通过 `wss://` 使用 WebSocket binary frame，WASM 负责固定编码、证书 profile 解析、transcript 和 record 状态机，WebCrypto 负责不可导出 key 的签名、ECDH、HKDF 和 AES-GCM 操作。
- 该通道的 client/server certificate 使用 CAM 独立的 application-channel certificate profile/intermediate；客户端证书只在内层握手中发送和证明，**不是**浏览器 TLS ClientHello 的 mTLS 证书。它不能满足 `mtls-request-protected`，也不能填充 `transport.mtls_verified`。
- application-channel certificate key、现有 application-signing key、native mTLS key 和每通道 ephemeral ECDH key 必须分离。证书只绑定 subject/device 和用途，不直接赋予业务 role/action。
- 第一版 `browser-channel-request-protected` 保留现有 session、P-256 HTTP signature、OCRA/POTP、challenge 原子消费和 Gateway attestation，只增加证书认证的加密通道；不能因握手成功而隐式降级或删除请求级 proof。
- WASM 混淆只提高逆向成本，不抵抗同源 XSS、恶意扩展、被替换的 HTML/JS/WASM 或完全失陷终端。若要把 Gateway 视为不可信，必须另外解决静态代码和 trust bundle 的独立分发信任；SRI/WASM 不可读性不能单独提供该保证。
- Gateway 可以转发 opaque channel frame，但必须由 SCO/专用 channel terminator 解密并验证 inner request；外层 TLS 终止、内层应用密文转发和 TLS passthrough 是三个不同拓扑。
- 详细的证书 profile、握手、密钥派生、record、错误和 conformance 门禁见 [浏览器 WASM 应用层证书通道 Profile](10-browser-wasm-application-channel.md)。

## 5. 默认认证链路

1. 客户端加载已登记 P-256 application key；首台设备先通过 primary identity 和一次性 enrollment transaction 登记新 key。需要 mTLS 的 native/service 另加载 CAM client certificate。
2. 客户端获取 login challenge，并使用 key proof 证明持有私钥；SCO 通过 `IdentityProvider` 完成账号、LDAP/AD 或 OIDC 身份验证。
3. SCO 创建新 session 和 session-scoped POTP context，在该 login transaction 响应中下发 seed。
4. 客户端把 session cookie/token、seed key 和 private key 写入各自安全存储，再以 P-256 + OCRA seed-confirm proof 激活 context；confirm 响应不返回 seed。
5. 对 `request-protected` 路由，客户端通过 `challenge-issue` 获取绑定实际 HTTP 上下文的 challenge，按 OCRA suite 计算长字符串 POTP，再用 P-256 私钥签署同一上下文。
6. Gateway 负责 TLS/mTLS 预检和原始请求 attestation，SCO 按服务端 session 状态最终验证 credential、RFC 9421 签名、OCRA/POTP 和 challenge 原子消费。
7. SCO 输出最小 authentication context；外部授权层再决定 resource/action 是否允许。

## 6. 方案整体评估

### 6.1 保留的优势

- P-256 应用签名适配 WebCrypto，能覆盖浏览器、原生和服务 SDK 的共同密码学接口。
- session、非对称 key、POTP context、user factor 和 CAM 证书各自可撤销和轮换，单一材料泄露时有止损边界。
- OCRA challenge-response 加 RFC 9421 请求签名分别覆盖共享秘密 proof 和请求内容完整性，服务端原子消费解决并发重放。
- 路由分级让静态资源保持可缓存，同时把高价值 API、认证和 IAM 操作纳入强认证。
- CAM 与 SCO 分离，CA 私钥不进入认证服务，网关也不需要在每个请求同步调用 CAM。

### 6.2 必须正视的风险

- RFC 6287 是 Informational，且 OCRA 库的完整 HMAC/编码兼容性不能假设；没有自有向量和互操作测试就不能冻结协议。
- 浏览器中“不可导出 seed/private key”不能完全阻止同源 XSS 触发签名或 HMAC；高保证场景应使用独立 origin、CSP/Trusted Types，后续评估 WebAuthn/passkey。
- HttpOnly cookie、worker 和 non-extractable key 只降低直接读取/导出风险；完全同源 XSS 发起已认证操作不属于 v1 可阻断能力。
- 每请求 challenge + POTP + 签名会增加 Redis/KV 读写、网关 body digest 和延迟；静态资源豁免，challenge 预取和低风险 profile 只能作为不改变一次性语义的后续优化。
- session-scoped seed 简化了首版生命周期，但并发登录和大规模 session 会增加 context 数量；必须有 TTL、批量撤销、KMS 限流和存储容量预算。
- 长字符串 user-POTP 安全性较高但不适合人工记忆；首版应由认证器/SDK 生成，并设计恢复码、丢失设备和无障碍流程。
- 如果 user-POTP 与设备 POTP 保存在同一应用/设备中，它只提供独立密钥域和 step-up，不构成真正独立设备的 MFA。
- 网关改写、重复 header、body digest 和可信转发是最容易出现实现分歧的边界，必须以同一组拒绝向量约束 Nginx、APISIX 和 SDK。
- Redis、KMS、IdP、策略服务或 CAM 状态不可用时 fail-closed 会牺牲可用性；需要明确最大陈旧时间、SLO、摘流和事件响应，而不能临时 fail-open。

### 6.3 实现前仍需冻结的项目

- OCRA Q 的逐字段二进制编码、suite 字符串、base64url 43 字符输出和跨语言 test vectors。
- 各 route profile 的完整 allowlist、`/auth` bootstrap 例外、CSRF/CORS 和缓存头策略。
- seed 登录响应的受信 Gateway/直通 SCO 拓扑、login 幂等重试和 confirm 超时语义；HPKE 与 `SCO-BROWSER-AC/1` 作为后续独立 profile。
- session namespace 与拆分 context store 的具体 schema、Redis/KMS 权限和原子 rotation 操作。
- CAM certificate profile 的 SAN namespace、有效期和撤销最大陈旧时间；native mTLS 与 `SCO-BROWSER-AC/1` application-channel certificate 使用独立 profile。
- `IdentityProvider` 适配器的断言字段、链接/解绑和账号恢复责任。

## 7. 结论

本轮方案可以进入协议冻结和原型阶段，但不能把“证书 + OTP + session”简单实现成几个可选 header。核心首版仍应优先实现 `initial-enrollment`、`login-bootstrap`、`challenge-issue` 和 `request-protected`；`SCO-BROWSER-AC/1` 先作为有明确 threat model 的可选原型，与 CAM-managed native mTLS、HPKE 和浏览器托管 mTLS 分开验收。只有完成 handshake/record 向量、opaque Gateway 拓扑、WASM 供应链和浏览器 XSS/CSRF 评审后，才可提升为部署级 profile。
