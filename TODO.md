# SCO 实施 TODO

> 当前阶段：方案设计。`[x]` 在“本轮设计决策”中只表示结论已纳入文档，不表示服务或 SDK 已实现；其他章节的 `[x]` 才表示对应交付物已完成并验证。

## 状态说明

- `[ ]` 未开始或尚未完成评审
- `[-]` 进行中
- `[x]` 已完成当前章节所述的设计或实现交付物
- `P0` 阻塞协议、安全或互操作的前置事项
- `P1` MVP 必须项
- `P2` 可在 MVP 后交付

## 本轮设计决策

- [x] **POTP 规范**：`POTP` 保留为产品能力名，v1 wire profile 使用 `SCO-POTP-OCRA/1`，计算内核采用 RFC 6287 OCRA-1/HMAC-SHA-256；SCO 额外定义 HTTP 绑定、challenge TTL 和原子消费。
- [x] **路由策略**：静态 `js/css/wasm/png`、字体等 `public-static` 资源不带 POTP；受保护 `/api/**`、`/auth/**`、`/iam/**` 默认使用 `request-protected`，另有 `initial-enrollment`、`challenge-issue`、`channel-bootstrap`、`login-bootstrap` 和显式 `signed-only` 例外。
- [x] **seed 下发**：每个创建新 session 的 login transaction 响应逻辑一次下发 session context seed；响应 `no-store`，需 seed-confirm，refresh/普通 API 不返回旧 seed；v1 受控 Gateway 可属于 seed 信任边界，HPKE 后续另建 profile。
- [x] **客户端证书**：native/service 由 SDK 本地生成 key/CSR，经 SCO RA 调 CAM 签发；客户端只携带 CAM 公有 trust bundle。公网浏览器默认不启用 mTLS，使用 WebCrypto application credential。
- [x] **用户二次因子**：首版使用独立长字符串 `SCO-USER-OCRA/1`，不采用 6/8 位 TOTP，不复用设备 POTP seed。
- [x] **身份源**：定义通用 `IdentityProvider` SPI，预留本地账号、LDAP/AD、OIDC 等适配；MVP 先交付框架/契约和测试适配器。
- [x] **默认签名**：首版使用 WebCrypto 兼容的 ECDSA P-256 + SHA-256、RFC 9421、`ecdsa-p256-sha256`、P1363 raw 64-byte 签名；Ed25519 后续另建 profile。
- [x] **session 形态**：浏览器默认 `Secure; HttpOnly; SameSite` opaque cookie，native/service 使用安全存储 bearer；seed/private key 分别进入 WebCrypto/OS/KMS 安全存储。
- [x] **seed 粒度与 KV**：v1 每个 login session 一个 POTP context；session namespace 保存 subject/credential/public-key 引用、context、generation 和 seed version，seed 只以带 AAD 的 KMS envelope ciphertext/ref 存储；保留拆分 context store 方案。
- [x] **credential 绑定**：v1 application signing credential 与 CAM mTLS credential 使用两个独立 P-256 key，并由 SCO 显式绑定；同 SPKI 复用后续另建 profile。
- [x] **CAM/mTLS**：CAM 维护 CA/HSM、issue/renew/revoke、trust bundle 和 revocation feed；SCO 作为 RA，Gateway 终止/预检外部 mTLS 后通过内部 mTLS/envelope 调 SCO。
- [x] **浏览器应用通道边界**：候选 `SCO-BROWSER-AC/1` 叠加原生 HTTPS/WSS，使用独立 application-channel certificate、ephemeral ECDH 和 AEAD；WASM 只封装协议，不冒充 native mTLS、不承载长期私钥，首版仍保留 request-level P-256/OCRA proof。

## P0：框架定位和可行性门禁

> 本节来自[框架化评估与实施建议](docs/09-framework-assessment.md)。先用原型和数据验证关键假设，再冻结协议和铺开横向模块；安全参数不能为了实现便利而隐式降级。

- [ ] **P0** 明确 SCO v1 是高保证请求认证框架，而不是通用身份平台或 OAuth/OIDC 替代品；列出首批使用方、必要攻击模型和明确非目标。
- [ ] **P0** 冻结“核心能力 / 参考适配器 / 可选增强”矩阵；确认 User-POTP、真实 CAM、第二个 Gateway 和正式 LDAP/OIDC adapter 是否阻塞核心 MVP。
- [ ] **P0** 完成最小纵向原型：test IdentityProvider、initial enrollment、login/session/seed-confirm、一次 `request-protected` 请求、并发 replay 拒绝和 logout/revoke；原型阶段允许使用内存 repository 和测试 secret protector。
- [ ] **P0** 为 browser、native、service 分别建立 session token、P-256 key、POTP seed 和终端失陷的攻击收益矩阵，说明双 proof 的独立收益、剩余风险和 route profile 选择依据。
- [ ] **P0** 验证浏览器 seed provision/import 到 non-extractable WebCrypto key 的完整流程，记录 seed 暂存、同源 XSS 可调用边界、auth origin 和 Gateway 信任边界。
- [ ] **P0** 若首批要求应用层密文，完成 fake CAM + TypeScript/WebCrypto + WASM 的 `SCO-BROWSER-AC/1` 最小 handshake/record 原型；确认 WASM 代码、trust bundle 和 Gateway 替换时的实际安全边界。
- [ ] **P0** 若 Gate A 保留 application-channel 路线，建立其与 native mTLS、application signing、POTP 的密钥/证书域和攻击收益矩阵；明确 channel 是否只作为附加层。
- [ ] **P0** 若 Gate A 保留 application-channel 路线，在一个参考 Gateway 上验证 opaque WebSocket frame forward、SCO channel terminator、inner RFC 9421/RFC 9530 重建和 outer attestation 绑定。
- [ ] **P0** 建立可量化性能预算：目标 RPS、p50/p95/p99、challenge 额外 RTT、每请求 KV/KMS 操作数、body digest/缓冲上限、热点 session 和批量撤销成本。
- [ ] **P0** 用原型压测每请求 challenge、P-256 + OCRA 验证和 challenge CAS；在数据达标前不把 challenge 预取、验证缓存或多区域方案写入 v1 基线。
- [ ] **P0** 冻结 v1 HTTP 支持矩阵：body 大小、流式上传、chunked、压缩、重复 header、原始 query、path rewrite 和内部重编码；无法可靠验签的模式必须显式拒绝。
- [ ] **P0** 在 Nginx/APISIX 中选择一个首发参考 Gateway；第二个实现必须复用同一 conformance suite，不与核心闭环并行铺开。
- [ ] **P0** 首个实现只创建纵向闭环所需的内聚包；出现第二个实现、平台隔离或明确测试替换需求后再提取接口，禁止 Redis/KMS/Gateway 私有类型泄漏到协议核心。

### 建议执行顺序

1. **Gate A：定位与可行性**：完成本节的场景、范围、浏览器安全和性能原型。
2. **Gate B：协议内核**：完成安全参数、Go/TypeScript 向量、schema、OpenAPI 和 conformance runner。
3. **Gate C：最小纵向闭环**：用测试适配器跑通 enrollment 到 request proof，不并行实现全部 P1 组件。
4. **Gate D：生产参考实现**：接入生产 KV/KMS、一个 Gateway 和最小 Go/TypeScript SDK。
5. **Gate E：可选增强**：按已确认需求交付 User-POTP、CAM/mTLS、第二个 Gateway、正式身份源和多区域能力。

## P0：协议和安全参数冻结

- [ ] **P0** 冻结 `SCO-POTP-OCRA/1`：suite `OCRA-1:HOTP-SHA256-0:QH64-T30S`、Q typed-field 编码、DataInput 字节顺序、完整 HMAC 输出和 base64url 43 字符。
- [ ] **P0** 核对 RFC 6287 `t=0`、Q hex/padding 和已知 errata，完成 Go/TypeScript 独立实现的字节级互操作评审。
- [ ] **P0** 冻结 RFC 9421 P-256 profile：covered components、`@method/@query` 原样语义、P1363 signature value/Structured Field 编码、`created/expires` Unix Integer、`Content-Digest`、代理 canonicalization 和签名有效期。
- [ ] **P0** 冻结 route profile 表：`public-static`、`initial-enrollment`、`challenge-issue`、`login-bootstrap`、`channel-bootstrap`、`signed-only`、`request-protected`、`mtls-request-protected`、`browser-channel-request-protected` 的完整路径 allowlist 和 bootstrap 例外。
- [ ] **P0** 冻结 seed 登录响应：每新 session 一次、`login_transaction_id + Idempotency-Key`、pending/active/revoked 状态、seed-confirm、确认超时、受控 Gateway 信任边界和 TLS passthrough 方案。
- [ ] **P0** 冻结 session/context schema：token hash index、internal session key、subject/credential 引用、`seed_version -> ciphertext/ref`、TTL 和拆分存储迁移边界。
- [ ] **P0** 冻结验证顺序：session key、P-256 公钥/签名、context metadata、KMS seed、OCRA、challenge CAS；禁止客户端 `sid` 直接选择内部对象。
- [ ] **P0** 冻结 `IdentityProvider` SPI：输入、verified assertion、subject link/unlink、assurance level、provider failure、LDAP/OIDC 账号恢复责任。
- [x] **P0** 冻结 native/service v1 不复用 mTLS leaf SPKI；application signing 与 mTLS credential 两套 P-256 key，通过显式 subject/device 绑定。
- [ ] **P0** 冻结浏览器 cookie/CSRF/CORS/CSP/Trusted Types 和 auth origin 基线；明确 non-extractable key 不能完全抵御同源 XSS。
- [ ] **P0** 若 Gate A 保留 application-channel 路线，冻结 `SCO-BROWSER-AC/1` 的 WebSocket/Origin/`channel-establish` challenge、certificate profile、transcript encoding、ephemeral ECDH/HKDF/AES-GCM、record sequence/re-handshake、channel lifetime 和 revoke-close 语义。
- [ ] **P0** 冻结 tenant、audience、resource、action、auth level 和 policy version 的命名规则。
- [ ] **P0** 由安全评审确认 threat model、fail-closed、日志禁止字段、数据保留期和依赖故障 SLO。

## P0：设计产物

- [ ] **P0** 生成一份版本化安全参数表，作为文档、配置 schema、OpenAPI 和 SDK 的唯一参数来源。
- [ ] **P0** 绘制 login + seed response、request proof、session/credential/context rotation 和 revoke 的状态机与时序图。
- [ ] **P0** 定义 `Subject`、`IdentityBinding`、`Credential`、`Session`、`DynamicTokenContext`、`Challenge` 的 schema 和索引。
- [ ] **P0** 定义 Redis/KV key 命名、TTL、Lua/事务/CAS 边界、session namespace、批量撤销和故障恢复语义。
- [ ] **P0** 定义 KMS key hierarchy、AES-GCM/encryption-context envelope、AAD、权限、key version、rotation、backup 和 disaster recovery。
- [ ] **P0** 将状态码表转为 code registry，冻结 code 不复用和 route profile 错误映射。
- [ ] **P0** 生成 OpenAPI、JSON schema 和协议 conformance runner，并由 CI 校验其与版本化安全参数、状态码和 test vectors 一致。
- [ ] **P0** 生成 RFC 9421、RFC 9530 和 OCRA/POTP 的跨语言正负 test vectors。
- [ ] **P0** 若 Gate A 保留 application-channel 路线，生成 `SCO-BROWSER-AC/1` handshake/record vectors：CSR P1363/DER bridge、certificate path、transcript hashes/signatures、HKDF outputs、nonce/AAD/ciphertext、sequence/replay/re-handshake 和负向 cases。
- [ ] **P0** 若 Gate A 保留 application-channel 路线，定义 application-channel trust bundle 的初始锚、签名分发、版本 overlap、最小版本、撤销 freshness 和代码/HTML/WASM 独立分发假设。

## P1：认证服务 MVP

> 核心 MVP 只包含跑通高保证请求认证闭环所需能力。可选能力只有在 Gate A 明确为首批使用方的硬需求时，才提升为 P1。

- [ ] **P1** 搭建 discovery、primary identity、credential、session、challenge、POTP、policy、audit 模块边界。
- [ ] **P1** 实现配置 schema 和启动校验：issuer、TLS、route profiles、P-256、OCRA、KMS、Redis、IdentityProvider。
- [ ] **P1** 实现 discovery 和 capability negotiation，禁止通过 discovery 降级算法、HTTPS 或 route policy。
- [ ] **P1** 实现 `IdentityProvider` SPI、一个测试适配器和统一防枚举错误；LDAP/OIDC 正式适配器可按优先级后续交付。
- [ ] **P1** 实现 initial enrollment transaction、P-256 application credential proof-of-possession、状态机、查询、rotation 和 revoke。
- [ ] **P1** 实现匿名 login/challenge-issue、全新 session 创建、每新 session 的 `potp_provision` 登录响应和 seed-confirm。
- [ ] **P1** 实现 CSPRNG seed、KMS envelope、pending/confirm/active/rotating/revoked context 状态机。
- [ ] **P1** 实现 OCRA DataInput、完整 HMAC response、constant-time compare 和 challenge 原子消费。
- [ ] **P1** 实现 browser HttpOnly cookie、native bearer、idle/absolute timeout、refresh rotation/reuse detection 和 logout。
- [ ] **P1** 实现 session namespace 和拆分 context repository 接口；Redis 中不出现 seed 明文。
- [ ] **P1** 实现 route policy enforcement，确保静态资源免认证、受保护 API 默认 fail-closed、客户端不能降级。
- [ ] **P1** 实现统一错误 envelope、`request_id`、`WWW-Authenticate`、`Retry-After` 和响应/日志脱敏。
- [ ] **P1** 实现最小 authentication decision：valid、deny、step-up、auth policy version 和最小 claims。

## P1：参考 Gateway 和 SDK

> `SCO-BROWSER-AC/1` 默认仍是 P2 可选能力。若 Gate A 将它提升为首批 P1，必须把 client/server certificate profile、CAM/fake adapter、trust/revocation、channel terminator、SDK/WASM 和全部测试作为一个依赖闭包同时提升，不能只实现 runtime 而把证书生命周期留在 P2。

- [ ] **P1** 为选定的首发 Gateway 实现 route profile、rewrite 前请求捕获、body digest、内部 mTLS/signed envelope 和身份头清理。
- [ ] **P1** 实现最小 Go SDK 的 `KeyStore`、`DynamicTokenProvider`、primary identity callback、`SessionStore`、`Transport`、`Clock`；不为尚未进入 MVP 的可选能力预建空接口。
- [ ] **P1** 实现 Go SDK 的 login/seed import、challenge/OCRA、RFC 9421 P-256、refresh/logout/rotation 高层流程。
- [ ] **P1** 实现 TypeScript/WebCrypto SDK 的 non-extractable P-256/HMAC key、HttpOnly cookie 协作和 CSP/CSRF 示例。
- [ ] **P1** 若 profile 被提升为首批需求，实现 TypeScript/WebCrypto + WASM application-channel adapter：独立 certificate key、CSR、channel challenge、WSS handshake、AEAD record、sequence/re-handshake、close 和 secure storage；不得导出 raw private key/seed。
- [ ] **P1** 若 Gate A 将 profile 整体提升为首批需求，实现 channel terminator 的 inner request 解密、RFC 9421/RFC 9530/OCRA 验证和 `application_channel` internal envelope；不得设置 `transport.mtls_verified`。
- [ ] **P1** 实现幂等重试、server time 校准、未知提交结果、rotation `recommended/required` 和随机抖动。
- [ ] **P1** 生成 SDK compatibility matrix，并验证已发布 SDK 与当前协议版本的兼容范围。

## P1：测试与安全验证

- [ ] **P1** 验证 OCRA/P-256/Content-Digest 跨语言向量，包括 `t=0`、Q padding、P1363/DER 拒绝和 Structured Field 编码。
- [ ] **P1** 测试 challenge/POTP 并发消费、replay、expiry、context revoke 和多实例竞态。
- [ ] **P1** 测试 method/path/query/body、重复 header、代理 rewrite、chunked body、压缩和 Unicode/编码边界。
- [ ] **P1** 测试 session fixation、cookie/CSRF、idle/absolute expiry、refresh reuse、批量 logout 和撤销传播。
- [ ] **P1** 测试浏览器 XSS 场景对 non-extractable key 的调用边界、CSP/Trusted Types 和 auth origin 隔离。
- [ ] **P1** 测试 TLS termination、内部 gateway envelope 伪造和客户端身份头注入。
- [ ] **P1** 若 Gate A 将 profile 整体提升为首批需求，测试 application-channel 错误证书/SAN/EKU、server/client PoP、transcript 篡改、AEAD/sequence replay、channel revoke/expiry、stale trust、Gateway opaque forward 和 WASM artifact rollback。
- [ ] **P1** 注入 Redis/KMS/IdentityProvider/policy/clock/audit 故障，确认受保护路由 fail-closed。
- [ ] **P1** 完成 dependency scan、SBOM、secret scan、static analysis、fuzz、log redaction 和外部 penetration test。

## P2：增强能力

- [ ] **P2** 冻结 `SCO-USER-OCRA/1`：独立 suite、Q 字段、challenge TTL、factor 状态、失败锁定、recovery code 和 step-up token 语义；生成跨语言正负 test vectors。
- [ ] **P2** 定义 `UserPotpFactor` schema，实现独立 enrollment、KMS envelope、generation、challenge/response、原子消费、失败锁定和恢复码单次消费。
- [ ] **P2** 实现动作绑定的一次性 step-up token、factor rotation/revoke/recovery 和管理员审计；完成认证器形态、长字符串 UX 和无障碍评审。
- [ ] **P2** 冻结 CAM certificate profile：P-256、SAN namespace、EKU/KeyUsage、有效期、mTLS 终止、revocation freshness 和轮换责任。
- [ ] **P2** 实现 SCO RA 到 CAM 的 issue/renew/revoke/status/trust-bundle/revocation feed 契约、idempotency 和 fake adapter。
- [ ] **P2** 实现 native/service P-256 CSR、本地私钥、CAM 短期证书、activation proof，以及 trust/revocation feed 热更新和 fail-closed。
- [ ] **P2** 实现 P0 已冻结的 browser application-channel client/server certificate profile：独立 intermediate/EKU、SAN namespace、CSR/activation、issue/renew/revoke、trust bundle 和 revocation feed；不复用 native mTLS profile。
- [ ] **P2** 实现 browser channel certificate 的 WebCrypto CSR DER bridge、CAM fake/real adapter、短期 rotation、live channel close 和 session/certificate cascade policy。
- [ ] **P2** 测试 mTLS 错误 CA、SAN/EKU、过期/revoke 证书、TLS termination、CAM 故障和 gateway envelope 伪造。
- [ ] **P2** 为第二个 Gateway 实现同等能力，并通过与首发 Gateway 相同的 conformance suite。
- [ ] **P2** challenge 预取/批量化和受控 `signed-only` 性能 profile，不改变一次性消费语义。
- [ ] **P2** 正式 LDAP/AD、OIDC provider 适配器和外部授权/PDP 集成。
- [ ] **P2** WebAuthn/passkey、hardware attestation 和 device posture，提升浏览器 XSS 下的保证等级。
- [ ] **P2** 企业托管浏览器 mTLS/MDM certificate profile；普通公网 Web 继续不依赖 client certificate。
- [ ] **P2** `SCO-BROWSER-AC/1` 生产 profile 的多浏览器兼容、WASM artifact signing/reproducible build、独立 auth origin 和 channel terminator HA；普通公网 Web 未启用时继续使用 HTTPS + WebCrypto。
- [ ] **P2** 多租户 KMS 隔离、多区域 active-active、撤销传播监控和高可用优化。
- [ ] **P2** 短期 workload certificate 自动签发、无缝 rotation 和审计不可篡改存储。

## 发布前验收

- [ ] 所有适用于本次发布的 P0 决策、OpenAPI、schema、配置、test vectors 和状态码使用同一版本化参数；Gate A 已裁剪的可选 profile 不阻塞核心发布。
- [ ] `public-static` 不要求认证；`request-protected` 必须同时通过 session、P-256、OCRA/POTP 和 policy，未授权降级不可用。
- [ ] seed、P-256 private key、session/refresh token、POTP 和 challenge 明文不出现在日志、URL、错误详情或下游头；启用 User-POTP/mTLS 时同样保护 factor seed 和 mTLS private key。
- [ ] 任意 challenge 在并发环境最多成功一次；replay 有稳定业务码和审计事件。
- [ ] credential、POTP context 和 session 均可独立 revoke/rotate/recover；启用 mTLS/User-POTP 时，对应 certificate/factor 同样满足要求。
- [ ] 启用 application channel 时，application-channel credential、channel state、record keys 和 session 均可独立 revoke/rotate/close；application-channel 状态不得伪装为 native mTLS。
- [ ] Redis/KMS/IdentityProvider/policy 不可用时，受保护路由不会 fail-open；启用 CAM 时其故障同样不能转换为 allow。
- [ ] Go SDK、TypeScript/WebCrypto SDK 和一个首发参考 Gateway 通过同一协议向量及 conformance suite。
- [ ] 启用 application channel 时，WASM/TypeScript、channel terminator 和参考 Gateway opaque-forward 通过同一 handshake/record/conformance suite；WASM 不保存长期秘密。
- [ ] 完成浏览器 XSS/CSRF 评审、外部安全评审、渗透测试、运行手册和事件响应演练。

## 仍需产品/部署确认

- [ ] `/auth/**` 和 `/iam/**` 中哪些具体 bootstrap、health、metadata 路由属于 `public-static`、`initial-enrollment`、`challenge-issue`、`channel-bootstrap`、`login-bootstrap` 或 `signed-only`。
- [ ] 生产 Gateway 是否允许进入 seed 信任边界；若不允许，落实 TLS passthrough 到 SCO（HPKE 作为后续 profile，不在 v1 临时启用）。
- [ ] user-POTP 由专用认证器、同一 SDK 还是独立设备生成；长字符串是否需要人工 copy/paste 和无障碍支持。
- [ ] MVP 优先实现哪个正式身份源适配器：LDAP/AD、OIDC 还是仅提供 SPI 和测试 adapter。
- [ ] 首发参考 Gateway 选择 Nginx 还是 APISIX；另一个实现保持 P2，不能阻塞核心 MVP。
- [ ] 首批部署是否必须启用 CAM/mTLS；若不是，核心 MVP 只冻结 capability/profile 边界，不实现完整证书生命周期。
- [ ] 首批浏览器是否必须启用 `browser-channel-request-protected`；若不是，先完成 fake CAM/协议原型，普通公网 Web 继续使用 `HTTPS + WebCrypto`，不把 WASM channel 作为默认依赖。
- [ ] channel terminator 部署在 SCO、独立服务还是受控 Gateway；若 Gateway 不可信，确认 HTML/JS/WASM/trust bundle 的独立代码分发信任和 inner plaintext 边界。
- [x] native/service v1 统一采用两个显式绑定的 credential；同 SPKI 复用不在首版范围。
