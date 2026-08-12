# SDK、网关与部署运维设计

## 1. SDK 设计目标

SDK 负责把安全协议正确封装起来，不让业务方自行拼接 OCRA、HTTP signature、cookie 和重试逻辑。它同时要保留平台差异，尤其是浏览器 WebCrypto、原生安全存储、CAM 证书和服务间 KMS。

### 1.1 分层建议

```text
sco-client
  +-- sco-protocol       discovery、enrollment、challenge、RFC 9421 profile
  +-- sco-crypto         P-256 metadata、签名和 body digest
  +-- sco-potp           OCRA/POTP context、seed provision/confirm、rotation
  +-- sco-user-potp      user-POTP、step-up 和 recovery
  +-- sco-identity       IdentityProvider SPI、一次性 primary auth
  +-- sco-session        cookie/bearer、refresh、撤销状态
  +-- sco-transport      TLS/mTLS、代理、超时和连接池
  +-- sco-policy         route profile、allowlist 和配置校验
  +-- platform adapters  WebCrypto、Keychain、Keystore、KMS、TPM
```

实现可以在一个仓库中分包，但业务层不能直接依赖私钥/seed bytes、Redis key 或 CAM CA 私钥。

### 1.2 核心抽象

| 抽象 | 责任 | 关键约束 |
| --- | --- | --- |
| `KeyStore` | 创建/读取公钥 metadata、执行 P-256 sign、删除/锁定 key | 默认不导出私钥；浏览器使用 non-extractable CryptoKey |
| `CertificateProvider` | 提供 CAM client certificate 和 private-key handle | 不自动信任未知 CA；证书和 key 在本地安全存储 |
| `Signer` | 对 SDK 生成的 RFC 9421 profile 输入签名 | 固定 P-256/P1363 编码，调用方不能覆盖关键字段 |
| `DynamicTokenProvider` | 保存 session POTP seed/context，按 challenge 生成 OCRA response | seed 不导出给普通业务；校验 generation/context 绑定 |
| `UserPotpProvider` | 保存独立 user-POTP factor，生成 step-up response | 不复用设备 seed；长字符串由认证器/SDK 生成 |
| `IdentityProvider` | 提供一次性 local/LDAP/OIDC primary auth 结果 | 不在 SDK 配置中长期保存密码或 access token |
| `Transport` | HTTPS、可选 mTLS、代理、超时、连接池 | 默认验证服务端证书；生产拒绝 HTTP |
| `SessionStore` | 保存 cookie/bearer 引用和过期 metadata | 浏览器优先让 HttpOnly cookie 由浏览器管理 |
| `Clock` | 协议时间和 server time offset | 可注入测试时钟，生产不能被业务任意改写 |
| `AuthClient` | discovery、enrollment、login、seed-confirm、challenge、proof、refresh、logout | 统一返回结构化错误和安全事件 |
| `RetryPolicy` | 判断 challenge/网络错误是否可重试 | 未知提交结果的非幂等请求不自动重放 |

## 2. SDK 高层行为

### 2.1 初始化

SDK 启动按顺序：

1. 校验可信 issuer、tenant、audience、TLS 和 route profile 配置。
2. 获取并校验 discovery，只接受配置的可信 issuer。
3. 协商 `SCO/1`、`SCO-POTP-OCRA/1` 和 `ecdsa-p256-sha256`；拒绝未知或弱算法。
4. 加载/生成 P-256 application credential，并校验 `kid`、thumbprint 和登记状态。
5. 只有 native/service 的 mTLS profile 才加载 CAM client certificate；浏览器不因为缺少 client certificate 自动失败。v1 的 mTLS key 与 application signing key 独立。
6. 初始化 POTP/user-POTP 安全存储、server time offset 和日志脱敏。

发现文档变化不能关闭本地安全策略；算法、issuer、CA trust bundle、HTTP 模式和 cookie policy 只能通过部署级受控配置修改，并在启动时审计。

### 2.2 登录和 seed 接收

高层 API 可以提供 `login(primaryAuthProvider)`。内部执行 discovery、必要的 initial enrollment、login challenge、P-256 proof、`IdentityProvider` primary auth、session 创建、POTP context provision 和 seed-confirm 全流程。

每个创建新 session 的 login transaction 都返回一次该 session 的 seed；不是只有账号首次登录才返回。登录成功响应：

- 浏览器：同源 Gateway/BFF 设置 `__Host-sco_session` 或等价 `Secure; HttpOnly; SameSite` cookie；auth/API/IAM 不跨 host，JS 不读取 session 原文。
- native/service：opaque token 交给 `SessionStore` 的安全实现。
- POTP seed：只在该 login transaction 的 `potp_provision` 字段出现，交给 `DynamicTokenProvider` 立即导入安全存储并调用 seed-confirm；响应必须 `no-store`。pending TTL 内同一 idempotency transaction 可返回同一结果，超时后只重新 login，不补发旧 seed。
- 不返回 P-256 私钥、mTLS 私钥、user-POTP seed、内部数据库 ID 或未授权 claims。

v1 允许受控 Gateway 作为 seed 信任边界，要求无缓存/无日志和内部 mTLS；不信任 Gateway 的部署使用 TLS passthrough 到 SCO。HPKE 需独立 recipient-key profile，不能把 application signing key 当作加密 key。

### 2.3 认证请求与路由分级

业务调用 `Do(ctx, request)` 时，SDK 不能从用户输入选择 profile；它先通过服务端 route/challenge 响应取得 `authentication_profile + auth_policy_version + covered_components`，再执行行为：

| profile | SDK 行为 |
| --- | --- |
| `public-static` | 不附加 session、P-256 signature 或 POTP；保持缓存语义。 |
| `initial-enrollment` | 使用 primary identity/invite/admin transaction 登记首个 P-256 key；不要求旧 credential。 |
| `challenge-issue` | 使用 session + CSRF/Origin 获取目标 challenge；不要求目标 challenge/POTP。 |
| `signed-only` | 获取一次性 challenge，计算 RFC 9530 content digest，使用 P-256 RFC 9421 签名。 |
| `request-protected` | 获取绑定实际 RFC 9421 method/authority/path/query/content 的 challenge，生成 OCRA/POTP 43 字符 response，再完成 P-256 签名。 |
| `mtls-request-protected` | 以上行为加上 CAM client certificate 和 mTLS transport。 |

SDK 必须：

1. 在发送 body 前按 RFC 9530 计算 message content 的 `Content-Digest`，确保发送 bytes、Content-Encoding 和签名输入一致。
2. 使用服务端返回的 challenge `time_step`、OCRA profile 和 policy version，不自行拼接字段。
3. 对完全相同的 RFC 9421 请求上下文签名；POTP、challenge ID/value、profile/version、content digest 和 audience 纳入 covered components。
4. 收到 rotation `recommended/required` 时按受控状态机轮换，不把通知当作已完成轮换。
5. 只对尚未发送且可确认安全的请求重试；非幂等未知结果交给调用方或 idempotency key。

收到 `401` 不能默认“自动重新登录并再次提交原请求”，避免业务操作重复执行。

### 2.4 Session、seed 和 key 存储

- Web：session 用同源 HttpOnly cookie；P-256 private key 和 POTP seed key 放 WebCrypto/受控 IndexedDB/worker。non-extractable 降低导出风险，但 `CryptoKey` 可被 structured clone，同源 XSS 仍可能从 origin-scoped storage 取得 handle 并调用 key/cookie 发请求；Dedicated Worker 只是 SDK 工程边界。
- Native：session token、P-256 key handle、mTLS key handle 和 POTP seed 放 Keychain/Keystore/硬件-backed store。
- Service：优先 workload identity/KMS/HSM；短期 session 只放内存或受限 secret store。
- 多进程应用定义 token update lock，避免并发 refresh 触发 reuse detection 误报。
- SDK API 默认不返回 raw seed/private key 给业务代码；日志、异常和 telemetry 自动脱敏。

### 2.5 浏览器 Rust/WASM 协议核心

浏览器 TypeScript SDK 可以使用 Rust 编译的 WASM 处理 typed-field 编码、OCRA DataInput、RFC 9421 signature material 和 Structured Field 序列化。WASM 的作用是收敛协议实现、降低业务 JavaScript 直接篡改和静态阅读的便利性；它不是秘密容器，也不能阻止同源 XSS。

浏览器建议通过 Dedicated Auth Worker 执行以下闭环：固定 issuer/route policy 上限，加载版本匹配的 WASM，从浏览器规范化后的最终 `Request` 派生 covered components，缓冲 body，使用 WebCrypto 计算 digest/HMAC/ECDSA，构造认证 headers，并以 `redirect: "error"` 发送最终请求。业务 SDK API 不提供任意 `sign()`、`hmac()`、认证 header 覆盖或任意 fetch 能力；这不构成对同源恶意脚本的访问控制。

POTP seed 在 Worker 中直接导入 non-extractable HMAC `CryptoKey`，P-256 private key 也只以 WebCrypto handle 使用；二者都不传入 WASM。WASM 接收公开字段、32-byte content digest、OCRA DataInput、短期 HMAC output 或 64-byte P1363 signature，且必须做严格长度和 profile 校验。WASM、ABI、WebCrypto、challenge 或请求支持矩阵发生错误时，`request-protected` 立即 fail-closed，不允许生产 SDK 透明退回纯 TypeScript proof。

详细的 Rust target、Worker API、CSP、静态资源和发布门禁见[浏览器 Rust/WASM 协议核心设计](10-rust-wasm-browser-design.md)。

## 3. 配置模型

### 3.1 必填配置

- `issuer`：可信 SCO issuer，必须 HTTPS（loopback 开发例外）。
- `audience`：目标服务固定标识，不从用户输入拼接。
- `tenant`：明确租户上下文。
- `key_store`：P-256 key 创建和 sign 实现。
- `dynamic_token_provider`：POTP context/seed 安全存储和 OCRA 计算实现。
- `user_potp_provider`：独立 user-POTP factor 的安全输入/计算实现（无此能力时显式禁用相关流程，不回退到 TOTP）。
- `identity_provider`：一次性 local/LDAP/OIDC primary auth callback 或服务端适配器。
- `transport`：服务端证书验证、代理、超时和可选 mTLS。

### 3.2 有上限的可配置项目

- challenge TTL、server clock skew、session refresh 提前量。
- route profile allowlist 和显式 `signed-only` 路由。
- POTP rotation 的提前量、请求数阈值和随机抖动。
- mTLS certificate source、CAM trust bundle 更新 callback 和 overlap 上限；v1 application signing/mTLS 两个 credential 独立绑定。
- 连接/请求超时、幂等请求重试次数和 backoff。
- 日志级别、trace 注入和脱敏策略。

服务端返回的 TTL、时钟容差和算法只能在本地安全上限内生效；调用方不能把 challenge 延长、把 `https_required` 改为 false 或把 `request-protected` 改成 bearer-only。

### 3.3 启动拒绝条件

- 生产 profile 使用非 loopback HTTP。
- P-256 key 不可用，或算法不在本地和服务端 allowlist。
- mTLS 开启但没有可信 CAM trust bundle 或安全 private-key handle。
- seed/private key 写入普通配置、localStorage、日志或 URL。
- cookie 的 Secure/HttpOnly/SameSite 组合不符合部署模式。
- challenge/session/context/user-POTP TTL 超出 policy 上限。

## 4. mTLS 和本地证书支持

### 4.1 模式定义

| 模式 | 适用场景 | 默认策略 |
| --- | --- | --- |
| HTTPS + WebCrypto | 浏览器、移动端 Web、普通 API | 服务端证书校验 + P-256 application proof；按 route 要求 session/POTP |
| HTTPS + mTLS | 企业设备、服务间、受控客户端 | CAM client certificate + P-256/OCRA proof；不把 mTLS 单独当作请求认证 |
| TLS 终止网关 + 内部 mTLS | 公网边缘架构 | Gateway 预检 + 内部可信 envelope + SCO 最终验证 |
| HTTP loopback | 本地开发和向量测试 | 测试身份/seed；生产 SDK 拒绝 |

### 4.2 证书来源

SDK 可接受：

- CAM enrollment 返回的证书链和 OS/hardware private-key handle。
- PEM certificate + 安全 private-key handle。
- PKCS#12 文件，但密码只能由受控 secret provider 提供。
- 短期 workload certificate callback。

SDK 不自动生成生产 CA、不接受请求指定任意 root，也不把浏览器普通 Web 强制到 mTLS。开发 helper 必须标记 dev-only，生产 issuer 拒绝。

### 4.3 轮换责任

SDK 按证书 `not_after` 发起 rotation；SCO 验证绑定和 policy；CAM 使用 HSM 签发/吊销；Gateway 热更新 trust/revocation feed。新证书和新 context 验证成功后释放旧材料，重叠窗口由 CAM/SCO policy 固定上限。

## 5. 网关适配

### 5.1 统一适配器

```text
extract_route_profile()
  -> public-static | login-bootstrap | signed-only | request-protected | mtls-request-protected

extract_request_context()
  -> rewrite 前 method, authority, normalized path/query, content digest

extract_transport_context()
  -> TLS state, verified client cert metadata, trusted proxy identity

call_sco_verify()
  -> allow | deny | step-up | dependency failure

apply_identity_context()
  -> strip client headers, inject allowlisted trusted headers
```

适配器不能自行实现另一套 OCRA 或 RFC 9421 规则。Nginx、APISIX、Go SDK 和 Rust/WASM + TypeScript/WebCrypto 浏览器 SDK 必须共享同一组向量和拒绝向量。

### 5.2 大请求体

无法把完整 body 传给 SCO 时，网关必须由可信模块验证 `Content-Digest`，或拒绝 body-sensitive profile；不能仅相信客户端自报 hash。大 body 的签名、压缩和 rewrite 规则必须在 route policy 中明确。

## 6. 部署和运维

- SCO Auth 至少两个无状态实例；session/challenge/context 的原子状态放 HA Redis/KV 或等价系统。
- 持久库保存 credential、CAM metadata、policy、identity binding 和审计；seed ciphertext 由 KMS 保护并按最小权限访问。
- CAM 独立高可用，CA key non-exportable；trust/revocation feed 版本化、签名并原子热更新。
- 外部网关和 SCO 的内部链路使用 mTLS/service identity；未知内部状态统一 fail-closed。
- 浏览器 WASM/glue/Worker 作为同一 content-hashed `public-static` 发布单元，`.wasm` 返回 `application/wasm` 和 immutable cache；HTML/asset manifest 采用短缓存或 `no-cache`，发布保留上一版本资源以避免版本混用。页面 CSP 使用最小 `wasm-unsafe-eval` 和 `worker-src 'self'`，Worker 脚本响应另带限制其 WASM/import/`connect-src` 的 CSP；均不启用 `unsafe-eval`。同源 manifest/hash 只解决缓存和版本一致性，不作为 origin 失陷后的完整性证明。
- 备份覆盖 credential/revocation/policy/audit；恢复后不能重新接受已撤销或旧 generation token。
- 指标覆盖 login、challenge issued/consumed/replay、P-256/POTP failure、session、context/user-POTP rotation、CAM/KMS/KV/IdP 延迟和 freshness。
- 日志禁止 Authorization、cookie、seed、POTP、challenge 明文、签名、密码和完整敏感 body。

## 7. 发布门槛

- 至少 Go 协议实现、Rust/WASM 浏览器协议核心、TypeScript/WebCrypto 集成和一个网关适配器完成互操作。
- RFC 9421 P-256、RFC 6287 OCRA DataInput、body digest、代理规范化和时钟边界都有正负向量。
- 通过并发 challenge consume、session fixation、refresh reuse、context rotation/revocation 和故障注入测试。
- 完成依赖审计、SBOM、密钥泄露扫描、日志脱敏检查、浏览器 XSS/CSRF 评审和外部安全测试。
