# SCO 框架化评估与实施建议

## 1. 文档定位

本文评估 SCO 当前设计是否合理、是否存在过度设计、能否作为通用框架，以及在进入正式实现前还需要完成哪些验证和裁剪。

本文不是协议规范，不覆盖已经冻结的安全决策。规范优先级仍以[架构评审与设计决策](00-architecture-review.md)定义的顺序为准；所有可执行事项统一维护在根目录的 [`TODO.md`](../TODO.md) 中，本文不维护第二份完成状态。

评估基于当前仓库快照。仓库仍处于方案设计阶段：没有 Go 源码、测试、可运行示例或第三方依赖，`go.mod` 目前只声明模块名和 Go 版本。因此，本文对安全性、互操作性和性能的评价是设计评审结论，不是实现验证结果。

## 2. 当前项目梳理

### 2.1 项目定位

SCO 的准确定位应是：

> 面向浏览器、原生客户端和服务间调用的高保证请求认证框架，使用服务端会话、P-256 应用签名和一次性 OCRA/POTP 请求证明，把主体、凭据、会话、受众和实际 HTTP 请求绑定在一起；可选浏览器应用通道在原生 HTTPS 上增加证书认证的内层 AEAD。

SCO 不应被描述为通用身份平台或 OAuth/OIDC 的替代品。它不负责业务授权、企业目录、完整风控或 CA 私钥管理；OIDC、LDAP/AD、CAM 和外部 PDP 均是其集成对象。

### 2.2 核心认证链路

```text
primary identity / enrollment
          |
          v
P-256 application credential proof
          |
          v
session + session-scoped POTP context
          |
          v
request challenge + RFC 9421 signature + OCRA/POTP
          |
          v
minimal authentication context
          |
          v
external authorization / downstream API
```

受保护请求的主要验证顺序为：

1. 由 cookie 或 bearer token hash 定位服务端 session。
2. 从 session 派生可信的 credential、POTP context、generation 和 policy version。
3. 验证 RFC 9421 P-256 应用签名和实际 HTTP 内容摘要。
4. 读取并解封装 session-scoped POTP seed，验证 OCRA/POTP。
5. 原子消费一次性 challenge。
6. 输出最小 authentication context，授权由外部组件继续处理。

### 2.3 组件和职责

| 组件 | 核心职责 | 框架属性 |
| --- | --- | --- |
| SCO Auth Service | enrollment、session、challenge、request proof、policy 和认证决策 | 核心 |
| Protocol/Crypto | RFC 9421、RFC 9530、P-256、OCRA profile 和测试向量 | 核心 |
| Client SDK | 密钥、session、challenge、签名、POTP 和安全重试 | 核心协议能力，平台实现可替换 |
| IdentityProvider | 把本地账号、LDAP/AD 或 OIDC 结果映射为可信身份断言 | 核心 SPI，具体适配器可选 |
| Session/Challenge Store | 短期状态、TTL、限流和原子消费 | 核心接口，Redis 是生产适配器之一 |
| Secret Protector | seed envelope、密钥版本和解封装 | 核心接口，KMS/HSM 是生产适配器 |
| Gateway/PEP | TLS 终止、路由 enforcement、原始请求 attestation | 集成适配器，首版只需一个参考实现 |
| CAM/mTLS | client certificate 生命周期和撤销 feed | 可选高保证能力 |
| Browser application channel | `SCO-BROWSER-AC/1`、独立证书、WASM/WebCrypto、opaque frame terminator | 可选高保证能力，不是 native mTLS |
| User-POTP | 登录增强、step-up 和恢复 | 可选能力，不应阻塞核心请求认证闭环 |
| Audit/PDP integration | 安全事件和外部授权衔接 | 审计契约属于核心，后端可替换 |

### 2.4 当前交付状态

| 维度 | 状态 | 结论 |
| --- | --- | --- |
| 架构和威胁模型 | 已有较完整文档 | 可以进入原型验证 |
| Wire protocol | 尚未冻结 | 不能承诺跨语言兼容 |
| OpenAPI/schema/code registry | 尚未生成 | 尚无机器可读契约 |
| Go 服务和 SDK | 未实现 | 模块边界尚未经代码验证 |
| TypeScript/WebCrypto SDK | 未实现 | 浏览器 seed 导入和代理边界尚未经验证 |
| WASM application-channel SDK | 未实现 | handshake/record、证书链、WebCrypto bridge、供应链和浏览器兼容性尚未经验证 |
| Gateway/CAM 适配 | 未实现 | 部署拓扑和请求规范化风险尚未经验证 |
| 测试和基准 | 未实现 | 安全、性能和可用性结论均待实证 |

## 3. 总体评估

### 3.1 结论

当前设计在“高保证、强请求绑定、服务端可撤销”的目标下总体合理，不属于无目的地堆叠安全机制。主要问题不是领域对象数量，而是以下两类复杂度尚未被实证：

1. **协议必要复杂度**：自定义 OCRA wire profile、RFC 9421 代理规范化、每请求 challenge 和双 proof 是否能够稳定跨语言、跨网关实现。
2. **首版交付复杂度**：User-POTP、CAM、mTLS、两个网关、两个 SDK、多个身份源和完整运维能力同时进入 MVP，范围明显过大。

因此，项目适合作为高保证认证框架继续推进，但不适合作为覆盖所有认证场景的通用基础库一次性交付。正确策略是保留安全边界，缩小首个纵向闭环，用原型和数据决定后续能力，而不是通过弱化协议来换取表面上的简单。

### 3.2 合理的设计

#### 认证与授权分离

SCO 只证明请求身份和持有关系，资源、角色和数据权限交给下游或 PDP。这一边界清晰，也避免认证框架演变成不可替换的 IAM 单体。

#### 路由分级

`public-static`、`signed-only`、`request-protected`、`mtls-request-protected` 和 `browser-channel-request-protected` 允许部署按风险选择成本。服务端决定 profile 且客户端不能自行降级，这比“所有路由使用同一套 header”更安全、更通用。

#### 服务端状态是真相源

session、credential、context、generation 和 policy version 都由服务端状态派生，客户端字段只做一致性检查，能够避免对象引用注入和策略降级。

#### 使用标准密码学原语

P-256、SHA-256、HMAC、RFC 9421、RFC 9530 和 RFC 6287 均有公开规范。SCO 自定义的是 profile 和生命周期，不是新的密码学原语。

#### 凭据生命周期分离

session、application credential、POTP context、user factor 和 mTLS certificate 可独立撤销。对于高保证部署，这种分离具有明确的事故止损价值。

#### 适配器边界方向正确

IdentityProvider、存储、KMS、Gateway 和 CAM 都可以通过契约接入。控制面和数据面首版允许同进程部署，也避免了尚未验证就强制微服务拆分。

## 4. 过度设计与主要风险

### 4.1 MVP 横向范围过大

评审前的 P1 同时覆盖认证服务、User-POTP、CAM、mTLS、Nginx、APISIX、Go SDK、TypeScript SDK、多个存储和完整安全验证。任何单项都包含独立状态机和故障边界，同时推进会导致协议问题只能在集成末期暴露。

**建议**：先完成单一纵向闭环：

```text
test IdentityProvider
  -> initial enrollment
  -> login/session/seed-confirm
  -> one request-protected request
  -> replay rejection
  -> logout/revoke
```

该闭环只需要一个 Auth Service、内存测试适配器、Go 协议实现和一个 TypeScript/WebCrypto 互操作客户端。User-POTP、真实 CAM 和第二个 Gateway 不应阻塞该闭环。

### 4.2 双 proof 的独立收益需要量化

P-256 application key 和 POTP seed 同时验证，可以抵抗“只泄露 session token”或“只泄露一种凭据”的攻击。但在浏览器中，两种材料由同一 origin 的代码调用；同源 XSS 可能同时调用签名和 HMAC，因此它们不是两个独立的人为认证因素。

**建议**：分别为 browser、native 和 service 场景建立攻击收益矩阵，明确双 proof 防御的具体泄露组合、剩余风险和成本。若无法证明某类路由需要双 proof，应由服务端策略显式使用 `signed-only`，而不是在客户端加入隐式降级。

### 4.3 每请求 challenge 是首要性能风险

`request-protected` 通常需要先签发 challenge，再发送实际请求，会增加一次网络往返、一次短期状态写入、验证读取和原子消费。请求验证还可能包含 body digest、公钥查询和 KMS 解封装。

这不等于设计错误，因为一次性 server challenge 提供了明确的重放边界。但在没有基准数据前，不能假定它适用于全部动态 API。

**建议**：协议冻结前建立性能预算并测量：

- challenge 和实际请求的端到端 p50、p95、p99 延迟。
- 每请求 KV 读写次数、KMS 调用次数和网关 body 缓冲量。
- 并发 challenge 的容量、热点 session 和批量撤销成本。
- Redis/KMS 故障时的拒绝行为和恢复时间。
- 大 body、流式 body、压缩和非幂等请求的支持边界。

challenge 预取、批量签发或短期本地缓存只能在不改变请求绑定和一次性消费语义的前提下评估，不能先写入协议再寻找安全解释。

### 4.4 自定义 OCRA profile 的互操作成本高

`SCO-POTP-OCRA/1` 固定了 typed-field 编码、Q hash、hex decode、128-byte padding、T 和完整 HMAC 输出。这些细节能够消除歧义，但也意味着不能直接依赖第三方库的默认行为。

**建议**：在开发业务模块前完成：

- 独立的 Go 和 TypeScript 原始字节实现。
- 正向、负向和边界 test vectors。
- `t=0`、Q padding、大小端、base64url 和时间边界测试。
- 版本化 conformance runner，供 SDK 和 Gateway 复用。

如果两套独立实现无法稳定互验，不应冻结该 profile。

### 4.5 User-POTP 不应成为核心 MVP 前置项

43 字符 user OCRA response 适合认证器或 SDK，不适合人工输入。如果 factor 与设备 POTP 位于同一设备或同一应用，它只提供独立密钥域和 step-up 语义，并不构成真正独立的 MFA。

**建议**：核心先保留通用 step-up 契约和一次性 token 语义；`SCO-USER-OCRA/1` 的具体实现应在确认认证器形态、恢复流程、无障碍要求和独立设备需求后交付。

### 4.6 CAM 和双网关不应同时阻塞核心验证

CAM/mTLS 对服务间和企业设备有价值，但不是公网浏览器的默认能力。Nginx 和 APISIX 同时首发还会把代理规范化问题扩大到两个实现。

**建议**：

- 核心只保留 CAM capability/profile 边界；进入 CAM 阶段后，先冻结 RA 契约并提供 fake adapter。
- 在 Nginx 和 APISIX 中选择一个参考 Gateway，跑通全部 conformance vectors。
- CAM 实体集成、证书撤销 feed 和第二个 Gateway 在核心闭环稳定后推进。

### 4.7 包和接口不应按设计图提前全部拆分

当前 SDK 文档列出了多个候选层次和接口。这些职责有价值，但在没有实现调用链之前就逐一建包，容易产生只有一个实现、参数高度重复的抽象。

**建议**：首个实现保持少量内聚包，只有在出现第二个实现、需要隔离平台能力或确有测试替换需求时再提取接口。Redis key、KMS SDK 类型、HTTP 框架类型和 CAM 客户端类型不得泄漏到协议核心 API。

### 4.8 HTTP 和代理边界仍不完整

RFC 9421 和 RFC 9530 的正确使用方向合理，但实际网关还必须处理重复 header、路径重写、原始 query、压缩、chunked body、超大 body、流式上传和内部重编码。

**建议**：在 v1 明确支持矩阵。无法可靠重算原始请求的模式应显式拒绝，而不是由不同 Gateway 自行解释。参考 Gateway 必须和 SDK 使用同一组接受/拒绝向量。

### 4.9 WASM 应用通道的新增复杂度

`SCO-BROWSER-AC/1` 能解决“Gateway 只转发密文但仍需要浏览器证书身份”的特定
问题，但它不是把浏览器变成 native mTLS。新增复杂度包括：

- CAM 需要独立 client/server application-channel certificate profile、intermediate、EKU、revocation feed 和 rotation 状态。
- 浏览器需要 CSR DER 组装、不可导出 WebCrypto key bridge、X.509 path/profile 校验、临时 ECDH、HKDF、AES-GCM record、sequence/re-handshake 和 WebSocket 生命周期。
- 当前 Gateway/SCO 契约默认能看到明文 HTTP method/path/body；opaque channel 需要 channel terminator 重新解析 inner request，并同时绑定 outer route/audience/attestation。
- HTML/JS/WASM/trust bundle 的代码分发会成为新的信任假设；混淆、worker 和 SRI 不能抵抗完全控制同源 origin 的攻击者。
- 证书握手、每请求 challenge、P-256/OCRA、KV/KMS 和 AEAD 的叠加成本必须用实际浏览器和网关基准验证。

**建议**：先把它作为独立、服务端显式选择的可选 profile，在一个固定 audience 和
一个 channel terminator 上完成 vectors、fake CAM、opaque Gateway 和撤销测试；
第一版继续保留 request-level P-256/OCRA proof，不把握手成功解释为 `mtls_verified`。

## 5. 通用性评估

### 5.1 适合作为稳定核心的能力

- 版本化 discovery、profile 和安全参数。
- Credential、Session、Challenge 和 DynamicTokenContext 领域语义。
- RFC 9421/RFC 9530/P-256/OCRA 编码及 conformance vectors。
- 服务端 route policy 和最小 authentication decision。
- IdentityProvider、session/challenge repository 和 secret protector 契约。
- 统一错误码、审计事件和敏感字段规则。

### 5.2 应作为可替换适配器的能力

- Redis 或其他支持原子操作的 KV。
- 云 KMS、HSM 或本地测试 protector。
- 本地账号、LDAP/AD 和 OIDC provider。
- Nginx、APISIX 或其他 Gateway。
- CAM、证书和 revocation feed。
- WebCrypto、Keychain、Keystore、TPM 和 service KMS keystore。
- WASM protocol core、WebSocket/WebTransport channel adapter 和 application-channel certificate provider。

### 5.3 不宜写死在核心中的部署假设

- 具体 `/api/**`、`/auth/**` 和 `/iam/**` 路径。核心应处理版本化 route policy，路径表由部署配置提供。
- Redis key 格式、某个云厂商的 KMS ciphertext 或数据库主键。
- Nginx/APISIX 私有 header 和 rewrite 规则。
- 某一种账号密码、LDAP schema 或 OIDC claim 映射。
- 浏览器和 native 共用同一种 session transport。

### 5.4 通用性的现实边界

SCO 的自定义 wire profile、每请求 challenge 和可信 Gateway 拓扑决定了它不会像普通 bearer-token 中间件一样“零成本接入”。其通用性来自稳定协议和可替换适配器，而不是适用于所有项目。

优先目标场景应是：

- 对 token-only replay 不可接受的高价值 API。
- 需要设备或 workload credential 绑定的企业系统。
- 已具备集中式 Gateway、KV 和 KMS 能力的多租户平台。
- 需要凭据独立撤销、轮换和强审计的内部平台。

普通内容站、低风险内部 CRUD、没有集中网关/KMS 的小型服务，不应被迫采用完整 `request-protected` profile。

## 6. 优化原则

### 6.1 先验证协议内核，再搭建完整服务

最先实现的代码应是纯协议和密码学内核、test vectors 与 conformance runner。存储、HTTP handler 和业务状态机只能依赖已经通过跨语言验证的内核。

### 6.2 以纵向闭环代替横向铺模块

先跑通一种身份源、一种存储、一种 Gateway 或直连拓扑以及一个受保护请求，再逐步替换适配器。不要先创建所有目录、接口和空实现。

### 6.3 只维护一个机器可读事实来源

安全参数、状态码、schema 和 OpenAPI 应由版本化机器可读文件生成文档或经 CI 校验。Markdown 用于解释设计，不应成为多个相互复制的参数源。

### 6.4 用数据决定性能优化

在基准测试前不引入 challenge 池、验证缓存、异步审计或多级本地缓存。优化必须说明一致性、撤销传播、最大陈旧时间和 fail-closed 行为。

### 6.5 保持安全能力可选，但不允许请求方降级

部署者可以为路由选择不同 profile；客户端不能通过省略字段选择更弱 profile。可选能力应体现在服务端版本化策略和编译/部署适配器中，而不是散落的布尔开关。

## 7. 不建议采用的表面简化

以下方案会改变当前安全目标，不应作为实现便利性优化直接采用：

| 表面简化 | 不建议原因 |
| --- | --- |
| 用 JWT + TOTP 直接替换 request challenge + OCRA | 普通 TOTP 不绑定具体 HTTP 请求，也不能提供同等的一次性并发消费语义 |
| 用 `hash(public_key + salt)` 派生 seed | 输入不是秘密，攻击者可以离线计算 |
| 默认复用 application signing key 和 mTLS leaf key | 密钥用途、平台存储、轮换和撤销域不同，扩大单钥失陷影响 |
| Redis/KMS 故障时 fail-open | 会把依赖故障直接转换为认证绕过 |
| 缓存一次认证结果并长期复用于不同请求 | 破坏请求内容绑定、challenge 一次性和撤销语义 |
| 增加客户端可选的 `jwt-only` 降级 | 客户端可控降级与服务端 route policy 原则冲突 |

如果产品确实需要低保证模式，应作为独立、服务端选择且有明确威胁模型的 profile 评审，不能借用 `request-protected` 名称。

## 8. 建议实施顺序

### 阶段 A：定位和可行性门禁

- 明确首批使用方、目标攻击模型、延迟目标、吞吐目标和可用性目标。
- 冻结核心能力、可选适配器和后续增强的边界。
- 完成浏览器 seed 导入、双 proof 和可信 Gateway 的安全可行性原型。
- 若首批确有端到端密文需求，完成 fake CAM + TypeScript/WebCrypto + WASM 的 `SCO-BROWSER-AC/1` handshake/record 原型，明确代码分发信任和 XSS 剩余风险。
- 选择一个参考 Gateway，不同时实现两个生产适配器。

### 阶段 B：协议内核

- 冻结安全参数表、OCRA profile 和 RFC 9421 profile。
- 完成 Go/TypeScript 独立实现和跨语言正负向向量。
- 若 Gate A 保留 application-channel 路线，冻结其 fixed field encoding、certificate profile、transcript、HKDF/AES-GCM、sequence/re-handshake 和 browser/WebCrypto ABI 向量；WASM 不是必需的密码学原语。
- 生成 OpenAPI、JSON schema、状态码 registry 和 conformance runner。

### 阶段 C：最小纵向闭环

- 使用测试 IdentityProvider、内存 repository 和测试 secret protector。
- 实现 enrollment、login、session、seed-confirm、challenge 和 request proof。
- 验证成功请求、并发重放、过期、撤销、错误签名和错误 body。
- 运行首轮延迟、吞吐和故障注入基准。

### 阶段 D：生产参考实现

- 接入 Redis、KMS、持久库和一个参考 Gateway。
- 完成 Go SDK 和 TypeScript/WebCrypto SDK 的最小生产流程。
- 完成日志脱敏、审计、指标、SLO、部署和事件响应文档。

### 阶段 E：可选增强

- User-POTP、正式 OIDC/LDAP adapter、CAM/mTLS、`SCO-BROWSER-AC/1` 生产化和第二个 Gateway。
- challenge 预取、WebAuthn/passkey、多区域和更高性能模式。

具体任务、优先级和完成状态见 [`TODO.md`](../TODO.md)。

## 9. 进入实现和发布的门禁

### 9.1 进入核心服务实现前

- Go 和 TypeScript 对同一 OCRA/P-256/Content-Digest 向量结果一致。
- 代理 rewrite、重复 header、query、压缩和 body 规则已经冻结。
- Session、Challenge、Credential 和 DynamicTokenContext 状态机有 schema 和原子操作定义。
- 浏览器 seed provision 原型已经明确可保护范围和 XSS 剩余风险。
- 若启用 application channel，WASM/WebCrypto handshake、证书链、record replay、opaque Gateway 和 artifact integrity 原型已经通过门禁。
- 每请求 challenge 的性能预算和首轮测量结果可接受。

### 9.2 进入生产试用前

- 一个 Gateway、一个生产 KV 和一个生产 KMS 适配器通过同一 conformance suite。
- replay、并发消费、refresh reuse、撤销传播和依赖故障测试通过。
- 若生产试用启用 application channel，其 certificate rotation/revoke、transcript/AEAD/sequence、trust freshness、WASM artifact rollback 和 channel terminator 故障测试通过。
- 敏感信息不出现在 URL、日志、trace、错误和下游身份头。
- 受保护路由在 Redis、KMS、IdentityProvider 或 policy 无法确认时保持 fail-closed。
- 有容量模型、SLO、运行手册、密钥轮换和事件响应流程。

## 10. 最终结论

SCO 的核心安全设计有明确目标，认证与授权边界、路由分级、服务端状态和凭据生命周期总体合理。它当前最需要优化的不是删除安全层，而是减少首版并行交付面，并用可执行原型证明自定义协议、浏览器模型、网关规范化和每请求 challenge 的可行性。

建议将 SCO 明确建设为“高保证请求认证框架”，以协议内核、conformance suite 和最小纵向闭环作为第一交付物；User-POTP、完整 CAM、第二个 Gateway 和多区域能力在核心闭环通过安全与性能门禁后再进入实现。
