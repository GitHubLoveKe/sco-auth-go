# SDK、网关与部署运维设计

## 1. SDK 设计目标

SDK 的职责是把安全协议正确地封装起来，而不是让业务方自行拼接签名 header。SDK 应提供统一的高层请求接口，同时允许平台接入自己的密钥存储、HTTP transport 和证书提供器。

### 1.1 分层建议

```text
sco-client
  +-- sco-protocol       discovery、challenge、RFC 9421 profile
  +-- sco-crypto         证书 metadata、签名和摘要
  +-- sco-potp           POTP context、固定长度 token 和 seed provision
  +-- sco-user-otp       用户二次 OTP、step-up 和恢复
  +-- sco-session        token、cookie、refresh、撤销状态
  +-- sco-transport      TLS/mTLS、代理、超时和连接池
  +-- sco-policy         认证安全配置校验和能力协商
  +-- platform adapters   WebCrypto、Keychain、Keystore、KMS、TPM
```

实现可以在一个仓库中分包，但边界要保持独立，避免业务层直接依赖私钥字节或 Redis 细节。

### 1.2 核心抽象

语言无关的接口语义如下，具体语言按惯用风格实现：

| 抽象 | 责任 | 关键约束 |
| --- | --- | --- |
| `KeyStore` | 创建、读取证书/公钥元数据、执行签名、删除/锁定 key | 默认不导出证书私钥；签名操作可要求用户解锁 |
| `Signer` | 使用证书对应私钥对已规范化输入签名 | 只接受 SDK 生成的 profile 输入，拒绝调用方任意覆盖关键字段 |
| `DynamicTokenProvider` | 保存 POTP seed/context、按 challenge 生成固定长度 token、执行 rotation | seed 不导出到普通业务；绑定 certificate/session/context |
| `UserOtpProvider` | 管理独立用户 OTP factor 和 step-up 输入 | 不复用 POTP seed；code/seed 不进日志 |
| `CertificateProvider` | 提供 mTLS client certificate 和 private-key handle | 不自动信任未知 CA；支持 PEM/PKCS#12/OS store 回调 |
| `Transport` | HTTPS、连接池、代理、超时、响应读取 | 默认验证服务端证书；禁止生产 HTTP |
| `SessionStore` | 安全保存 session/refresh token 和过期元数据 | 支持内存、系统安全存储和服务端托管 cookie |
| `Clock` | 获取协议时间并处理 server time offset | 可注入测试时钟，生产不能被普通业务配置任意改写 |
| `AuthClient` | discovery、login、provision、challenge、POTP、证书签名请求、refresh、logout | 统一返回结构化错误和安全事件 |
| `RetryPolicy` | 判断 challenge/网络/业务错误能否重试 | 不对未知提交结果的非幂等请求自动重放 |

## 2. SDK 高层行为

### 2.1 初始化

启动时 SDK 应按顺序：

1. 校验 issuer、audience、tenant 和 TLS 配置。
2. 获取并校验 discovery；只接受配置的可信 issuer。
3. 协商协议版本和算法 allowlist，不接受服务端要求的弱算法。
4. 加载或生成证书 credential；校验本地 `kid`、thumbprint 和服务端登记状态。
5. 初始化 POTP/user OTP 安全存储、时钟偏差和脱敏日志。

发现文档变化不能直接关闭本地安全策略。算法、HTTP 模式和证书校验只能通过部署级受控配置修改，并在启动时审计。

### 2.2 登录

高层 API 可以提供 `login(account, credentialProvider)`，但内部必须执行 discovery、登录 challenge、证书签名、primary auth、POTP context provision 和 session 建立全流程。密码输入应由一次性 callback 或安全 UI 提供，不能长期存在 SDK 配置对象中。

登录返回结构建议包含：

- `subject_id`、`tenant_id`、`sid`、`kid`。
- `auth_level`、`issued_at`、idle/absolute expiry。
- `needs_step_up` 或 `needs_enrollment` 状态。
- 不返回证书私钥、用户 OTP seed、内部数据库 ID 或未授权 claims；POTP seed 只由显式安全 provision 结果交给 `DynamicTokenProvider`。

### 2.3 认证请求

业务调用 `Do(ctx, request)` 时，SDK 自动：

1. 计算最终 body digest，确保发送 body 与签名内容一致。
2. 用目标 method、authority、path、query、audience 和 POTP context 获取 challenge。
3. 通过 `DynamicTokenProvider` 计算固定长度 POTP token。
4. 通过证书 `KeyStore` 完成 RFC 9421 签名，并覆盖 POTP token 摘要。
5. 添加 session、certificate ID、POTP context、challenge 和 RFC 9421 headers。
6. 发送请求并解析标准错误。
7. 仅对未发送成功且可安全确认的情况重新获取 challenge；不对非幂等未知结果盲目重试。

SDK 不应把“收到 401 就自动登录并再次提交原请求”作为默认行为，防止业务操作被重复执行。

### 2.4 Session 存储

- Web：优先 HttpOnly cookie 由浏览器管理；需要 JS 访问的状态只保存非敏感元数据。
- Native：session/refresh token 使用 Keychain/Keystore 等平台安全存储。
- Service：优先 workload identity/KMS，短期 token 放内存或受限 secret store。
- 多进程应用要定义 token 更新锁，避免并发 refresh 造成 reuse detection 误报。

## 3. SDK 配置模型

### 3.1 必填配置

- `issuer`：可信 SCO issuer，必须使用 HTTPS（本地 loopback 开发例外）。
- `audience`：目标服务的固定标识，不从用户输入直接拼接。
- `tenant`：多租户场景的明确租户上下文。
- `key_store`：平台实现或受控回调。
- `dynamic_token_provider`：POTP context/seed 的安全存储和计算实现。
- `user_otp_provider`：用户二次 OTP 的安全输入和 factor 引用。
- `transport`：服务端证书验证、代理和超时策略。

`DynamicTokenProvider` 不需要理解服务端 seed 的生成公式，只需验证 provision 响应的 context/generation，并把 seed 写入平台安全存储。seed provision 必须走端到端 TLS/mTLS；若网关不应接触 seed，则使用直连 SCO 或独立 HPKE 封装。

### 3.2 可配置但有上限的项目

- challenge TTL、clock skew、session refresh 提前量。
- POTP token alphabet/length（受最低熵和服务端上限约束）、context rotation 提前量。
- 连接和请求超时、并发 challenge 预取数量。
- mTLS certificate source、客户端 CA、证书轮换回调。
- 日志级别、trace 注入和脱敏策略。
- 幂等请求的重试次数和 backoff。

服务端返回的 TTL、时钟容差和算法只能在本地安全上限内生效。例如调用方不能把 45 秒 challenge 本地延长为 10 分钟，也不能把 `https_required` 改为 false 后连接生产 issuer。

### 3.3 配置校验

启动时拒绝：

- 生产 profile 使用非 loopback HTTP。
- 未配置可信根却启用证书 pinning 或 mTLS。
- 选择服务端不支持或本地不安全的算法。
- 将私钥内容写入普通配置、日志或 URL。
- cookie 的 Secure/HttpOnly/SameSite 组合不符合部署模式。
- challenge、session、POTP context 或用户 OTP TTL 超出服务端策略上限。

## 4. mTLS 和本地证书支持

### 4.1 模式定义

| 模式 | 适用场景 | 默认策略 |
| --- | --- | --- |
| HTTPS | 浏览器、移动端、普通 API | 必须验证服务端证书；普通 Web 使用 WebCrypto/WebAuthn 应用 proof，不依赖 client certificate |
| HTTPS + mTLS | 企业设备、服务间、受控客户端 | 额外校验 client cert，再执行证书签名和 POTP |
| TLS 终止网关 + 内部 mTLS | 公网边缘架构 | 网关到 SCO/下游使用可信内部链路 |
| HTTP loopback | 本地开发和协议测试 | 仅测试账号/测试 seed，生产 SDK 拒绝 |

“TLS 模式”统一归入 HTTPS 语义；SCO 不把裸 TLS、HTTP 和 HTTPS 混称为同一安全等级。

### 4.2 证书来源

SDK 可接受：

- OS key store / hardware-backed key 的引用。
- PEM certificate + private-key handle。
- PKCS#12 文件，由调用方通过安全 secret provider 提供密码。
- 动态 callback，用于短期 workload certificate。

SDK 不应默认自动生成生产 CA 或信任自签 CA。开发环境可以提供明确的 dev-only helper，但生成的证书必须标记为开发用途，不能被生产 profile 接受。

### 4.3 证书轮换

证书轮换与 POTP context 轮换可以协调但不强制同步。SDK 应在证书或 context 接近过期时发出可观测事件，支持新旧材料短暂重叠，并在新证书和新 context 验证成功后释放旧材料。

## 5. 网关适配设计

### 5.1 统一适配层

建议定义一个 Gateway Adapter 契约，适配 Nginx、APISIX、Envoy 或其他 PEP：

```text
extract_request_context()
  -> rewrite 前的 external method, authority, normalized path/query, content digest

extract_transport_context()
  -> tls state, verified client cert metadata, trusted proxy identity

call_sco_verify()
  -> allow | deny | step-up | dependency failure

apply_identity_context()
  -> strip client headers, inject allowlisted trusted headers
```

适配器不能自行实现另一套签名规则。所有实现都必须在 rewrite 前验证客户端签名，或保持签名字段透明并向 SCO 提供可信 `original_request_hash`；所有实现通过同一组跨语言签名向量和拒绝向量。

### 5.2 大请求体

网关不一定能把完整 body 传给认证服务。推荐：

- 客户端在发送 body 前计算 `Content-Digest`，并用 POTP context 生成动态 token。
- 网关在转发下游前验证或委托可信模块验证 digest。
- SCO 只验证签名覆盖的 digest 与网关报告的 digest 一致。
- 无法可信计算 digest 的路由禁止使用 body-sensitive 签名，或限制为只读/小 body 路由。

不能仅相信客户端自报的 body hash，否则代理改 body 后仍可能通过认证。

## 6. 部署拓扑

### 6.1 直接服务模式

```text
SDK -> HTTPS -> SCO Auth -> protected service
```

适合内部服务或 MVP。业务服务可以直接调用 SCO verify，但仍应使用统一的 audience 和认证 policy；资源授权由业务服务自身负责。

### 6.2 网关模式

```text
Client -> HTTPS/mTLS -> Nginx/APISIX (PEP)
                         |  mTLS/internal auth
                         v
                      SCO Auth (authentication)
                         |
                         v
                    Downstream APIs
```

网关执行传输和认证 enforcement，credential/session 的真相和撤销集中在 SCO；资源授权由网关或业务授权层负责。高吞吐部署可以缓存证书和非敏感认证 policy，但必须保留 challenge/session 的安全检查。

### 6.3 高可用部署

- SCO Auth 至少两个无状态实例，前置健康检查和滚动发布。
- Redis 使用 HA/哨兵/集群或等价可靠 KV，并启用 TLS、ACL、备份和容量告警。
- 持久库使用主从/多副本；credential/revocation 更新需要可观测传播延迟。
- KMS/HSM 配置多可用区访问和密钥版本轮换；服务启动时检查权限而非读取明文密钥。
- CAM 使用独立的高可用部署和内部 mTLS；trust bundle/CRL/OCSP feed 以版本化、签名方式发布给网关。
- 服务发现、时钟、证书和策略配置要有版本与回滚记录。

## 7. 运维和可观测性

### 7.1 指标

至少收集：

- login success/failure、challenge issued/consumed/replay/expired。
- certificate signature/POTP failure 按算法、route、tenant/context 分类，但不把原始 key/token 作为 label。
- session active/refresh/revoked、credential/context rotation/revocation、user OTP failure/lock。
- Redis/KMS/CAM/IdP/认证策略服务延迟、错误率、连接池、trust/revocation feed 新鲜度、时钟偏差。
- 网关 allow/deny/step-up、503 fail-closed 次数和下游身份头注入错误。

### 7.2 Trace 和日志

所有链路传递 `request_id` 和受控 trace ID。日志字段采用白名单和分级脱敏，禁止将 Authorization、cookie、challenge value、POTP token、signature、任何 seed、密码和完整 body 写入日志。异常堆栈只在受保护运维系统可见。

### 7.3 告警

- 同一 credential/context 的 replay、证书签名失败或来源网络突增。
- 短时间大量 enrollment、rotation、logout-all 或恢复操作。
- 撤销传播延迟、CAM/Redis/KMS 不可用、时钟偏差超阈值。
- 网关认证失败率突变、未知业务码、任何 fail-open 配置尝试。

## 8. 配置、发布和灾备

- 环境分离：开发、测试、预发布和生产使用不同 issuer、KMS key、CA、Redis 和账号。
- 安全配置通过版本控制和审批发布；启动时做 schema、范围和互斥项校验。
- 数据备份至少覆盖 credential metadata、revocation、policy 和审计；session/challenge 可按恢复目标决定是否恢复，但恢复后必须避免旧 token 被重新接受。
- 灾备切换后，所有 token issuer、key version、audience 和撤销版本必须一致或强制重新登录。
- 密钥轮换采用双 key overlap、验证新旧版本、分批切换、撤销旧版本和回滚窗口。
- 运行手册必须包含：Redis 故障、KMS/CAM 故障、CA 过期、误撤销、私钥丢失、批量 session 撤销和安全事件响应。

## 9. 测试和发布门槛

发布前必须有：

- 协议互操作测试：至少 Go SDK、一个浏览器/TypeScript SDK 和网关适配器，覆盖证书签名、POTP 和用户 OTP 的独立生命周期。
- RFC 9421 签名向量、body digest、代理规范化和时钟边界测试。
- Redis 原子消费和多实例并发测试。
- 故障注入验证 KMS/Redis/IdP/认证策略服务不可用时的 fail-closed 行为。
- 安全扫描、依赖审计、SBOM、密钥泄露扫描和最小权限检查。
- 预发布灰度：仅测试租户启用新 profile，观测拒绝原因和延迟，再扩大范围。

## 10. 版本演进

- 协议版本、签名 profile、数据 schema、业务码和 SDK major version 分开管理。
- 算法新增采用 capability negotiation；算法废弃先告警，再禁止新 credential，最后拒绝旧 credential。
- 所有 breaking change 先更新 discovery 和兼容矩阵，再部署服务，最后升级 SDK/网关。
- 文档、OpenAPI、签名向量和状态码表必须在同一变更中更新。
