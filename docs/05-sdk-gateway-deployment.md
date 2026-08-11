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
  +-- sco-app-channel    application certificate、WASM framing、handshake、record/re-handshake
  +-- sco-policy         route profile、allowlist 和配置校验
  +-- platform adapters  WebCrypto、WASM、Keychain、Keystore、KMS、TPM
```

实现可以在一个仓库中分包，但业务层不能直接依赖私钥/seed bytes、Redis key 或 CAM CA 私钥。

### 1.2 核心抽象

| 抽象 | 责任 | 关键约束 |
| --- | --- | --- |
| `KeyStore` | 创建/读取公钥 metadata、执行 P-256 sign、删除/锁定 key | 默认不导出私钥；浏览器使用 non-extractable CryptoKey |
| `CertificateProvider` | 提供 CAM client certificate 和 private-key handle | 不自动信任未知 CA；证书和 key 在本地安全存储 |
| `ApplicationChannelProvider` | 提供 browser application-channel certificate、channel handshake/record state | 与 native `CertificateProvider` 分离；不暴露私钥 raw bytes；不能返回 native mTLS 状态 |
| `Signer` | 对 SDK 生成的 RFC 9421 profile 输入签名 | 固定 P-256/P1363 编码，调用方不能覆盖关键字段 |
| `DynamicTokenProvider` | 保存 session POTP seed/context，按 challenge 生成 OCRA response | seed 不导出给普通业务；校验 generation/context 绑定 |
| `UserPotpProvider` | 保存独立 user-POTP factor，生成 step-up response | 不复用设备 seed；长字符串由认证器/SDK 生成 |
| `IdentityProvider` | 提供一次性 local/LDAP/OIDC primary auth 结果 | 不在 SDK 配置中长期保存密码或 access token |
| `Transport` | HTTPS、可选 mTLS、代理、超时、连接池 | 默认验证服务端证书；生产拒绝 HTTP |
| `ApplicationChannel` | 在 `wss` 上建立证书认证的内层 AEAD channel | 只使用服务端选择的 `SCO-BROWSER-AC/1`；不修改 outer TLS；第一版叠加现有 request proof |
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
6. 仅当服务端 route policy 和本地 allowlist 都启用 `SCO-BROWSER-AC/1` 时，加载独立 application-channel certificate/non-extractable `CryptoKey` 对象、受信 bundle 和 WASM module；校验 module/profile/bundle version，绝不把它映射为 native mTLS。
7. 初始化 POTP/user-POTP 安全存储、server time offset 和日志脱敏。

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
| `channel-bootstrap` | 使用普通 HTTPS 获取 `channel-establish` challenge，再以 active session、Origin 和固定 subprotocol 发起 WebSocket Upgrade；不要求尚未建立的 channel。 |
| `signed-only` | 获取一次性 challenge，计算 RFC 9530 content digest，使用 P-256 RFC 9421 签名。 |
| `request-protected` | 获取绑定实际 RFC 9421 method/authority/path/query/content 的 challenge，生成 OCRA/POTP 43 字符 response，再完成 P-256 签名。 |
| `mtls-request-protected` | 以上行为加上 CAM client certificate 和 mTLS transport。 |
| `browser-channel-request-protected` | 获取 `channel-establish` challenge，使用独立 application-channel certificate 完成 `SCO-BROWSER-AC/1` 握手；在内层 AEAD record 中继续提交 `request-protected` 的签名/POTP proof。 |

SDK 必须：

1. 在发送 body 前按 RFC 9530 计算 message content 的 `Content-Digest`，确保发送 bytes、Content-Encoding 和签名输入一致。
2. 使用服务端返回的 challenge `time_step`、OCRA profile 和 policy version，不自行拼接字段。
3. 对完全相同的 RFC 9421 请求上下文签名；POTP、challenge ID/value、profile/version、content digest 和 audience 纳入 covered components。
4. 收到 rotation `recommended/required` 时按受控状态机轮换，不把通知当作已完成轮换。
5. 只对尚未发送且可确认安全的请求重试；非幂等未知结果交给调用方或 idempotency key。
6. 对 channel 严格维护每方向 sequence、record size、absolute expiry、阈值前 re-handshake 和 certificate/session revoke；断线后不自动重放未知结果的 inner request。

收到 `401` 不能默认“自动重新登录并再次提交原请求”，避免业务操作重复执行。

### 2.4 Session、seed 和 key 存储

- Web：session 用同源 HttpOnly cookie；P-256 application-signing key、可选 application-channel certificate key 和 POTP seed key 分别放 WebCrypto/受控 IndexedDB/worker。non-extractable 降低导出风险，但不能抵御同源 XSS 调用 key/cookie 发请求；长期 key/seed raw bytes 不进入 WASM linear memory。
- application-channel ephemeral private key、handshake/application traffic keys、IV 和 sequence 只存在于当前连接的内存状态。reload、crash、worker restart 或断线后全部丢弃并用新 challenge/ECDH/channel 重建；禁止持久化或从旧 sequence 恢复，避免 nonce reuse/rollback。
- Native：session token、P-256 key handle、mTLS key handle 和 POTP seed 放 Keychain/Keystore/硬件-backed store。
- Service：优先 workload identity/KMS/HSM；短期 session 只放内存或受限 secret store。
- 多进程应用定义 token update lock，避免并发 refresh 触发 reuse detection 误报。
- SDK API 默认不返回 raw seed/private key 给业务代码；日志、异常和 telemetry 自动脱敏。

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
- `application_channel`（启用相关 route 时）：固定 issuer/endpoint/profile、独立 certificate/key provider、受信 bundle、WASM artifact/version 和 channel policy。

### 3.2 有上限的可配置项目

- challenge TTL、server clock skew、session refresh 提前量。
- route profile allowlist 和显式 `signed-only` 路由。
- POTP rotation 的提前量、请求数阈值和随机抖动。
- mTLS certificate source、CAM trust bundle 更新 callback 和 overlap 上限；v1 application signing/mTLS 两个 credential 独立绑定。
- application-channel certificate/trust bundle source、channel lifetime、record size、re-handshake threshold 和并发 channel 上限；不能放宽服务端上限或与 native mTLS bundle 混用。
- 连接/请求超时、幂等请求重试次数和 backoff。
- 日志级别、trace 注入和脱敏策略。

服务端返回的 TTL、时钟容差和算法只能在本地安全上限内生效；调用方不能把 challenge 延长、把 `https_required` 改为 false 或把 `request-protected` 改成 bearer-only。

### 3.3 启动拒绝条件

- 生产 profile 使用非 loopback HTTP。
- P-256 key 不可用，或算法不在本地和服务端 allowlist。
- mTLS 开启但没有可信 CAM trust bundle 或安全 private-key handle。
- `SCO-BROWSER-AC/1` 开启但没有可信 application-channel bundle、安全 non-extractable WebCrypto `CryptoKey` 对象、匹配 WASM/profile version、Origin allowlist，或无法维护连接生命周期内的内存 AEAD/sequence state。
- seed/private key 写入普通配置、localStorage、日志或 URL。
- cookie 的 Secure/HttpOnly/SameSite 组合不符合部署模式。
- challenge/session/context/user-POTP TTL 超出 policy 上限。

## 4. mTLS 和本地证书支持

### 4.1 模式定义

| 模式 | 适用场景 | 默认策略 |
| --- | --- | --- |
| HTTPS + WebCrypto | 浏览器、移动端 Web、普通 API | 服务端证书校验 + P-256 application proof；按 route 要求 session/POTP |
| HTTPS + mTLS | 企业设备、服务间、受控客户端 | CAM client certificate + P-256/OCRA proof；不把 mTLS 单独当作请求认证 |
| HTTPS/WSS + browser application channel | 普通浏览器的可选端到端应用通道 | outer TLS + 独立 application certificate PoP + ephemeral ECDH/AEAD + inner request proof；不报告 native mTLS |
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

### 4.4 浏览器 WASM application channel

WASM module 只封装固定编码、DER/X.509 profile、handshake transcript 和 record
状态机；浏览器网络仍由 WebSocket API 提供，密钥操作仍由 WebCrypto 执行。建议
WASM ABI 只暴露高层 `createClientHello`、`acceptServerHello`、`sealRecord`、
`openRecord`、`requestRehandshake` 和 `close`，不暴露任意私钥 export/sign/decrypt。

`.wasm` 与 JS glue 使用内容寻址文件名、`application/wasm`、签名发布、受控 CSP
和依赖锁定。普通 Web 部署必须把提供 HTML/JS/WASM 的 origin 列入信任边界；要
防 outer Gateway 替换代码，必须由独立打包应用/扩展/策略提供 pinned manifest key、
编译前 signature/hash 验证和单调 minimum version。符号裁剪、压缩和混淆只提高
逆向成本，不得在 threat model 中当作密钥保护。完整 profile 和浏览器限制见
[浏览器 WASM 应用层证书通道 Profile](10-browser-wasm-application-channel.md)。

## 5. 网关适配

### 5.1 统一适配器

```text
extract_route_profile()
  -> public-static | login-bootstrap | initial-enrollment | challenge-issue | channel-bootstrap
   | signed-only | request-protected | mtls-request-protected | browser-channel-request-protected

extract_request_context()
  -> rewrite 前 method, authority, normalized path/query, content digest

extract_transport_context()
  -> outer TLS state, verified native client cert metadata, application-channel attestation, trusted proxy identity

call_sco_verify()
  -> allow | deny | step-up | dependency failure

apply_identity_context()
  -> strip client headers, inject allowlisted trusted headers
```

适配器不能自行实现另一套 OCRA、RFC 9421 或 application-channel record 规则。Nginx、APISIX、channel terminator 和 Go/TypeScript/WASM SDK 必须共享同一组向量和拒绝向量。

### 5.2 大请求体

无法把完整 body 传给 SCO 时，网关必须由可信模块验证 `Content-Digest`，或拒绝 body-sensitive profile；不能仅相信客户端自报 hash。大 body 的签名、压缩和 rewrite 规则必须在 route policy 中明确。

application-channel route 的 outer Gateway 本来就看不到 inner body，不适用上述
Gateway digest 规则。channel terminator 必须按 inner schema 限制 body/record size，
解密后重算 `Content-Digest` 并产生受认证的 terminator envelope；outer frame hash
不能替代它。流式 inner body 在第一版不支持，需另立 chunk/ordering profile。

## 6. 部署和运维

- SCO Auth 至少两个无状态实例；session/challenge/context 的原子状态放 HA Redis/KV 或等价系统。
- 持久库保存 credential、CAM metadata、policy、identity binding 和审计；seed ciphertext 由 KMS 保护并按最小权限访问。
- CAM 独立高可用，CA key non-exportable；trust/revocation feed 版本化、签名并原子热更新。
- 外部网关和 SCO 的内部链路使用 mTLS/service identity；未知内部状态统一 fail-closed。
- 备份覆盖 credential/revocation/policy/audit；恢复后不能重新接受已撤销或旧 generation token。
- 指标覆盖 login、challenge issued/consumed/replay、P-256/POTP failure、session、context/user-POTP rotation、CAM/KMS/KV/IdP 延迟和 freshness。
- 启用 application channel 时增加 handshake success/failure、certificate PoP、AEAD failure、sequence replay、channel lifetime/re-handshake、WASM load/version 和 opaque-forward 延迟指标；指标不得包含证书链、密钥、明文或完整 transcript。
- 日志禁止 Authorization、cookie、seed、POTP、challenge 明文、签名、密码和完整敏感 body。

## 7. 发布门槛

- 至少 Go SDK、TypeScript/WebCrypto SDK 和一个网关适配器完成互操作。
- 启用 application-channel profile 的发布需要 TypeScript/WebCrypto/WASM 与 channel terminator 的独立互操作；普通 WebCrypto SDK 在未启用该 profile 时不应加载或信任 channel certificate。
- RFC 9421 P-256、RFC 6287 OCRA DataInput、body digest、代理规范化和时钟边界都有正负向量。
- 通过并发 challenge consume、session fixation、refresh reuse、context rotation/revocation 和故障注入测试。
- 完成依赖审计、SBOM、密钥泄露扫描、日志脱敏检查、浏览器 XSS/CSRF 评审和外部安全测试。
- 启用 application channel 的发布完成 WASM reproducible build、artifact signature/hash、独立 bootstrap 或 Trusted Web Origin 声明、CSP/MIME/cache、trust bundle rotation、certificate path、handshake/record/replay 和 Gateway 不解密转发测试。
