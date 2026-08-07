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
- [x] **路由策略**：静态 `js/css/png`、字体等 `public-static` 资源不带 POTP；受保护 `/api/**`、`/auth/**`、`/iam/**` 默认使用 `request-protected`，另有 `initial-enrollment`、`challenge-issue`、`login-bootstrap` 和显式 `signed-only` 例外。
- [x] **seed 下发**：每个创建新 session 的 login transaction 响应逻辑一次下发 session context seed；响应 `no-store`，需 seed-confirm，refresh/普通 API 不返回旧 seed；v1 受控 Gateway 可属于 seed 信任边界，HPKE 后续另建 profile。
- [x] **客户端证书**：native/service 由 SDK 本地生成 key/CSR，经 SCO RA 调 CAM 签发；客户端只携带 CAM 公有 trust bundle。公网浏览器默认不启用 mTLS，使用 WebCrypto application credential。
- [x] **用户二次因子**：首版使用独立长字符串 `SCO-USER-OCRA/1`，不采用 6/8 位 TOTP，不复用设备 POTP seed。
- [x] **身份源**：定义通用 `IdentityProvider` SPI，预留本地账号、LDAP/AD、OIDC 等适配；MVP 先交付框架/契约和测试适配器。
- [x] **默认签名**：首版使用 WebCrypto 兼容的 ECDSA P-256 + SHA-256、RFC 9421、`ecdsa-p256-sha256`、P1363 raw 64-byte 签名；Ed25519 后续另建 profile。
- [x] **session 形态**：浏览器默认 `Secure; HttpOnly; SameSite` opaque cookie，native/service 使用安全存储 bearer；seed/private key 分别进入 WebCrypto/OS/KMS 安全存储。
- [x] **seed 粒度与 KV**：v1 每个 login session 一个 POTP context；session namespace 保存 subject/credential/public-key 引用、context、generation 和 seed version，seed 只以带 AAD 的 KMS envelope ciphertext/ref 存储；保留拆分 context store 方案。
- [x] **credential 绑定**：v1 application signing credential 与 CAM mTLS credential 使用两个独立 P-256 key，并由 SCO 显式绑定；同 SPKI 复用后续另建 profile。
- [x] **CAM/mTLS**：CAM 维护 CA/HSM、issue/renew/revoke、trust bundle 和 revocation feed；SCO 作为 RA，Gateway 终止/预检外部 mTLS 后通过内部 mTLS/envelope 调 SCO。

## P0：协议和安全参数冻结

- [ ] **P0** 冻结 `SCO-POTP-OCRA/1`：suite `OCRA-1:HOTP-SHA256-0:QH64-T30S`、Q typed-field 编码、DataInput 字节顺序、完整 HMAC 输出和 base64url 43 字符。
- [ ] **P0** 核对 RFC 6287 `t=0`、Q hex/padding 和已知 errata，完成 Go/TypeScript 独立实现的字节级互操作评审。
- [ ] **P0** 冻结 `SCO-USER-OCRA/1`：独立 suite、Q 字段、challenge TTL、factor 状态、失败锁定、recovery code 和 step-up token 语义。
- [ ] **P0** 冻结 RFC 9421 P-256 profile：covered components、`@method/@query` 原样语义、P1363 signature value/Structured Field 编码、`created/expires` Unix Integer、`Content-Digest`、代理 canonicalization 和签名有效期。
- [ ] **P0** 冻结 route profile 表：`public-static`、`initial-enrollment`、`challenge-issue`、`login-bootstrap`、`signed-only`、`request-protected`、`mtls-request-protected` 的完整路径 allowlist 和 bootstrap 例外。
- [ ] **P0** 冻结 seed 登录响应：每新 session 一次、`login_transaction_id + Idempotency-Key`、pending/active/revoked 状态、seed-confirm、确认超时、受控 Gateway 信任边界和 TLS passthrough 方案。
- [ ] **P0** 冻结 session/context schema：token hash index、internal session key、subject/credential 引用、`seed_version -> ciphertext/ref`、TTL 和拆分存储迁移边界。
- [ ] **P0** 冻结验证顺序：session key、P-256 公钥/签名、context metadata、KMS seed、OCRA、challenge CAS；禁止客户端 `sid` 直接选择内部对象。
- [ ] **P0** 冻结 `IdentityProvider` SPI：输入、verified assertion、subject link/unlink、assurance level、provider failure、LDAP/OIDC 账号恢复责任。
- [ ] **P0** 冻结 CAM certificate profile：P-256、SAN namespace、EKU/KeyUsage、有效期、mTLS 终止、revocation freshness 和轮换责任。
- [x] **P0** 冻结 native/service v1 不复用 mTLS leaf SPKI；application signing 与 mTLS credential 两套 P-256 key，通过显式 subject/device 绑定。
- [ ] **P0** 冻结浏览器 cookie/CSRF/CORS/CSP/Trusted Types 和 auth origin 基线；明确 non-extractable key 不能完全抵御同源 XSS。
- [ ] **P0** 冻结 tenant、audience、resource、action、auth level 和 policy version 的命名规则。
- [ ] **P0** 由安全评审确认 threat model、fail-closed、日志禁止字段、数据保留期和依赖故障 SLO。

## P0：设计产物

- [ ] **P0** 生成一份版本化安全参数表，作为文档、配置 schema、OpenAPI 和 SDK 的唯一参数来源。
- [ ] **P0** 绘制 login + seed response、request proof、user-POTP step-up、credential/context rotation、recovery 的状态机和时序图。
- [ ] **P0** 定义 `Subject`、`IdentityBinding`、`Credential`、`ClientCertificate`、`Session`、`DynamicTokenContext`、`UserPotpFactor`、`Challenge` 的 schema 和索引。
- [ ] **P0** 定义 Redis/KV key 命名、TTL、Lua/事务/CAS 边界、session namespace、批量撤销和故障恢复语义。
- [ ] **P0** 定义 KMS key hierarchy、AES-GCM/encryption-context envelope、AAD、权限、key version、rotation、backup 和 disaster recovery。
- [ ] **P0** 定义 CAM trust bundle/CRL/OCSP feed 的版本、签名、热更新、旧新链 overlap 和最大陈旧时间。
- [ ] **P0** 将状态码表转为 code registry，冻结 code 不复用和 route profile 错误映射。
- [ ] **P0** 生成 RFC 9421、RFC 9530、OCRA/POTP 和 user-POTP 的跨语言正负 test vectors。

## P1：认证服务 MVP

- [ ] **P1** 搭建 discovery、primary identity、credential、session、challenge、POTP、user-POTP、policy、audit 模块边界。
- [ ] **P1** 实现配置 schema 和启动校验：issuer、TLS、route profiles、P-256、OCRA、KMS、Redis、CAM、IdentityProvider。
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

## P1：User-POTP

- [ ] **P1** 实现独立 `UserPotpFactor` enrollment、KMS envelope 和 generation，不与 POTP context 共用任何 secret/state。
- [ ] **P1** 实现 `SCO-USER-OCRA/1` challenge/response、原子消费、失败计数、锁定和恢复码单次消费。
- [ ] **P1** 实现动作绑定的一次性 step-up token，并验证 session、subject、purpose、resource、action 和 expiry。
- [ ] **P1** 实现 factor rotation、revoke、recovery 和管理员审计；完成长字符串输入/认证器 UX 评审。

## P1：CAM、Gateway 和 SDK

- [ ] **P1** 实现 SCO RA 到 CAM 的 issue/renew/revoke/status/trust-bundle/revocation feed 契约和 idempotency。
- [ ] **P1** 实现 native/service P-256 CSR、本地私钥、CAM 短期证书、SAN/EKU/有效期和 activation proof。
- [ ] **P1** 实现 Nginx/APISIX 的 CAM trust bundle 预检、revocation cache、版本化热更新和 fail-closed。
- [ ] **P1** 实现 Gateway route profile、rewrite 前请求捕获、body digest、内部 mTLS/signed envelope 和身份头清理。
- [ ] **P1** 实现 Go SDK 的 `KeyStore`、`CertificateProvider`、`DynamicTokenProvider`、`UserPotpProvider`、`IdentityProvider`、`SessionStore`、`Transport`、`Clock`。
- [ ] **P1** 实现 Go SDK 的 login/seed import、challenge/OCRA、RFC 9421 P-256、refresh/logout/rotation 高层流程。
- [ ] **P1** 实现 TypeScript/WebCrypto SDK 的 non-extractable P-256/HMAC key、HttpOnly cookie 协作和 CSP/CSRF 示例。
- [ ] **P1** 实现幂等重试、server time 校准、未知提交结果、rotation `recommended/required` 和随机抖动。
- [ ] **P1** 生成 OpenAPI、JSON schema、code registry 和 SDK compatibility matrix。

## P1：测试与安全验证

- [ ] **P1** 验证 OCRA/P-256/Content-Digest 跨语言向量，包括 `t=0`、Q padding、P1363/DER 拒绝和 Structured Field 编码。
- [ ] **P1** 测试 challenge/POTP/user-POTP 并发消费、replay、expiry、context/factor revoke 和多实例竞态。
- [ ] **P1** 测试 method/path/query/body、重复 header、代理 rewrite、chunked body、压缩和 Unicode/编码边界。
- [ ] **P1** 测试 session fixation、cookie/CSRF、idle/absolute expiry、refresh reuse、批量 logout 和撤销传播。
- [ ] **P1** 测试浏览器 XSS 场景对 non-extractable key 的调用边界、CSP/Trusted Types 和 auth origin 隔离。
- [ ] **P1** 测试 mTLS 错误 CA、SAN/EKU、过期/revoke 证书、TLS termination 和 gateway envelope 伪造。
- [ ] **P1** 注入 Redis/KMS/CAM/IdentityProvider/policy/clock/audit 故障，确认受保护路由 fail-closed。
- [ ] **P1** 完成 dependency scan、SBOM、secret scan、static analysis、fuzz、log redaction 和外部 penetration test。

## P2：增强能力

- [ ] **P2** challenge 预取/批量化和受控 `signed-only` 性能 profile，不改变一次性消费语义。
- [ ] **P2** 正式 LDAP/AD、OIDC provider 适配器和外部授权/PDP 集成。
- [ ] **P2** WebAuthn/passkey、hardware attestation 和 device posture，提升浏览器 XSS 下的保证等级。
- [ ] **P2** 企业托管浏览器 mTLS/MDM certificate profile；普通公网 Web 继续不依赖 client certificate。
- [ ] **P2** 多租户 KMS 隔离、多区域 active-active、撤销传播监控和高可用优化。
- [ ] **P2** 短期 workload certificate 自动签发、无缝 rotation 和审计不可篡改存储。

## 发布前验收

- [ ] 所有 P0 决策、OpenAPI、schema、配置、test vectors 和状态码使用同一版本化参数。
- [ ] `public-static` 不要求认证；`request-protected` 必须同时通过 session、P-256、OCRA/POTP 和 policy，未授权降级不可用。
- [ ] seed、user factor seed、P-256/mTLS private key、session/refresh token、POTP 和 challenge 明文不出现在日志、URL、错误详情或下游头。
- [ ] 任意 challenge 在并发环境最多成功一次；replay 有稳定业务码和审计事件。
- [ ] credential、mTLS certificate、POTP context、user factor、session 均可独立 revoke/rotate/recover。
- [ ] Redis/KMS/CAM/IdentityProvider/policy 不可用时，受保护路由不会 fail-open。
- [ ] Go SDK、TypeScript/WebCrypto SDK、Nginx/APISIX 至少各一个实现通过同一协议向量。
- [ ] 完成浏览器 XSS/CSRF 评审、外部安全评审、渗透测试、运行手册和事件响应演练。

## 仍需产品/部署确认

- [ ] `/auth/**` 和 `/iam/**` 中哪些具体 bootstrap、health、metadata 路由属于 `public-static`、`initial-enrollment`、`challenge-issue`、`login-bootstrap` 或 `signed-only`。
- [ ] 生产 Gateway 是否允许进入 seed 信任边界；若不允许，落实 TLS passthrough 到 SCO（HPKE 作为后续 profile，不在 v1 临时启用）。
- [ ] user-POTP 由专用认证器、同一 SDK 还是独立设备生成；长字符串是否需要人工 copy/paste 和无障碍支持。
- [ ] MVP 优先实现哪个正式身份源适配器：LDAP/AD、OIDC 还是仅提供 SPI 和测试 adapter。
- [x] native/service v1 统一采用两个显式绑定的 credential；同 SPKI 复用不在首版范围。
