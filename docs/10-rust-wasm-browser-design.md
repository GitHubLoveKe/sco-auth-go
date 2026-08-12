# 浏览器 Rust/WASM 协议核心设计

> 状态：设计提案。当前仓库尚未包含 TypeScript、Rust 或 WASM 实现；本文件定义浏览器原型和后续生产实现必须遵守的边界，不冻结尚未完成向量验证的 wire protocol。

## 1. 目标与非目标

浏览器 SDK 对协议编码、OCRA DataInput、RFC 9421 signature base 和 Structured Field 序列化有大量精确的字节处理。将这些确定性、无状态且不应由业务代码自行拼接的逻辑实现为 Rust 编译的 WebAssembly，可以减少应用层可直接修改的 JavaScript 面积，并提高静态逆向和随手篡改的成本。

这里的“加密混淆”仅指编译产物、符号裁剪和有限的实现隐藏效果，**不是**密码学意义上的加密、秘密存储、完整性保护或 XSS 防护。浏览器下载的 `.wasm` 仍是攻击者可获取、调试和逆向的公开代码；认证强度仍来自服务端策略、TLS、一次性 challenge、WebCrypto 密钥和服务端验证。

本设计的目标是：

- 用 Rust/WASM 实现浏览器 SDK 中可跨平台复用的确定性协议编码与输入校验。
- 让浏览器私钥和 POTP seed 在 WebCrypto 的不可导出 `CryptoKey` 中使用，不进入 WASM 线性内存。
- 把正常 SDK 调用路径中的请求准备、签名和发送收敛到受控 Worker，减少业务代码误改已签名请求的机会。
- 在配置为 Rust/WASM 的生产 SDK 中，WASM、WebCrypto、策略或版本校验失败时对受保护请求 fail-closed，不透明切换到另一套运行时实现，也不退回到 bearer-only 或更弱 profile。
- 保持 Rust 与 Go 协议内核的独立实现，并用同一组版本化向量证明字节级互操作。

本设计不做以下事情：

- 不把 WASM 当作 seed、P-256 私钥、cookie、密码或 session token 的容器。
- 不在 WASM 内调用网络、读取 IndexedDB、操作 DOM、决定 route profile 或持久化认证状态。
- 不用混淆替代 CSP、Trusted Types、依赖治理、CSRF、CORS、独立 auth origin 或服务端验证。
- 不在协议冻结前把函数 ABI、错误码或 Rust crate API 视为公开稳定接口。
- 不为了引入 WASM 而改变 `SCO-POTP-OCRA/1`、RFC 9421 或 RFC 9530 的安全语义。

## 2. 总体架构

浏览器侧采用“主线程业务 UI - 专用认证 Worker - Rust/WASM + WebCrypto”的结构。Worker 是减少正常业务代码接触认证细节的工程边界，不是对同源 XSS 的隔离边界。

```text
业务 UI / TypeScript 应用
        |
        | 受限的高层认证操作
        v
Dedicated Auth Worker
  +-------------------------------+
  | 固定 issuer / route allowlist |
  | challenge 与请求状态校验       |
  | 受限 IndexedDB 元数据访问      |
  | WebCrypto HMAC / ECDSA         |
  | Rust/WASM protocol adapter     |
  | 最终 Fetch 调度                |
  +-------------------------------+
        |                 |
        | HTTPS           | 静态加载
        v                 v
Gateway / SCO Auth     content-hashed .wasm + glue
```

同源 Dedicated Worker 与页面共享 origin 安全边界。IndexedDB 以 origin 隔离，持久化的 `CryptoKey` 可以被 structured clone；已执行的同源脚本可能直接打开相同数据库并调用该 key。因此 Worker 只能约束受支持的 SDK API 和降低误用，不能向恶意同源脚本隐藏 key handle。本文后续“业务 UI 不接收 key”均指 SDK 契约，不是浏览器强制的访问控制。

需要隔离普通业务 origin 时，必须另建 auth-origin/BFF 部署：独立 auth origin 持有 cookie、Worker、IndexedDB 和 WebCrypto key，并通过严格校验 `targetOrigin`、来源、nonce 与操作 allowlist 的 iframe/window RPC 接受高层操作，再由该 origin 的 BFF 代理受保护 API。不能通过创建跨 origin Dedicated Worker 达到这一目的。该拓扑还需冻结 frame/popup、CSRF、CORS、存储分区和浏览器兼容策略；它仍不能抵御 auth origin 自身的 XSS，也不能阻止业务 origin XSS 调用已允许的高层操作。

受保护请求的最终 `fetch` 由认证 Worker 发送。应用层只提交经过约束的操作描述、允许的相对路径、方法、headers 和已缓冲 body；Worker 从浏览器规范化后的 prepared `Request` 派生 covered components，加入 proof 后再次确认这些 components 未变化，再发送最终 `Request`。首版不支持无法完整缓冲和准确重放的流式 body、隐式生成边界的 `FormData`、未知 `Content-Encoding`、redirect 或未冻结的代理改写模式。

`public-static` 仍不进入认证数据面。WASM、其 JavaScript glue、Worker 脚本、字体和其他启动资源可公开缓存，但服务端不得因请求带有 cookie 而为这些资源建立、刷新或反射认证状态。

## 3. 职责与数据边界

| 位置 | 允许的职责 | SDK 契约禁止暴露或接收 |
| --- | --- | --- |
| 业务 UI / TypeScript | 发起受限高层操作、展示已脱敏结果、处理业务状态 | seed、private key、session 原文、通用 `sign()`/`hmac()` 能力 |
| Auth Worker | 固定可信 issuer、校验 challenge/profile、冻结请求、调用 WebCrypto、发送最终请求 | 可导出的 private key/seed、可由业务任意控制的签名 oracle |
| Rust/WASM | typed-field 编码、长度/字符校验、Q hash、OCRA DataInput、signature material、Structured Field 序列化 | raw seed、`CryptoKey`、private key、cookie、密码、网络和持久化权限 |
| WebCrypto | 使用 non-extractable HMAC/P-256 key 执行 HMAC 和签名 | 向 WASM、主线程或日志导出 key material |
| Gateway / SCO Auth | 服务端选择 profile、重新计算请求上下文、验证签名/POTP、原子消费 challenge | 信任客户端声明的 canonical string、`sid` 或 route profile |

POTP seed 的登录响应通过受控 SDK 路径在 Worker 内处理：Worker 从 `no-store` 响应读取 seed、导入 non-extractable HMAC `CryptoKey`、持久化允许的 key handle/受控 metadata，并继续完成 seed-confirm。SDK 不把 seed 或 key handle 传给 WASM、主线程、localStorage、URL、日志或 telemetry；但同源恶意脚本仍可能访问 origin-scoped IndexedDB 中的 key handle。JavaScript 运行时无法对所有内存副本提供可靠清零保证，因此设计重点是避免创建不必要副本，而不是声称可以可靠擦除浏览器内存或靠 Worker 隐藏 key。

P-256 私钥同样由 WebCrypto 创建或加载为 non-extractable key。WASM 只接收待签名的 signature base bytes，WebCrypto 返回固定 64-byte P1363 签名；WASM 可以验证长度并完成 header 结构化序列化，但不能取得私钥。

完整 HMAC 输出和最终 P1363 signature 是短期认证证明，也按敏感值处理：不写入日志、错误、URL、trace、指标 label 或长期存储。它们可以在 Worker 与 WASM 的调用边界短暂传递，但不改变 seed/private key 不出 WebCrypto 的约束。

## 4. 受保护请求流程

1. SDK 启动时，Worker 从部署配置取得固定 HTTPS issuer、tenant、audience 上限、route allowlist 和本地协议 allowlist；发现文档只能在这些上限内补充信息，不能降低策略。
2. Worker 加载同一发布版本的 WASM、glue 和 ABI manifest，校验预期 ABI、协议版本和 build ID。静态资源加载、缓存一致性或版本校验失败时，禁用受保护请求；同源 manifest/hash 不被描述为抵御 origin 失陷的完整性证明。
3. 应用调用一个受限的高层操作，而不是要求 Worker 暴露任意 `sign`、`hmac` 或 header 拼接接口。Worker 校验方法、相对 URL、header allowlist、body 类型/大小和 route/profile 是否处于本地允许范围。
4. Worker 用固定绝对 URL、受限 method、显式 headers 和已缓冲 body 构造 prepared `Request`，再从该对象读取 Fetch 规范化后的 URL、method 和 headers 作为 covered components。SDK 禁止浏览器可继续改写的 method/body/header 模式，禁止应用覆盖 `Host`、`Content-Length`、cookie 和认证 headers，并对 protected fetch 固定 `redirect: "error"`、同源 credentials 和受控 referrer policy。
5. Worker 从 prepared `Request` 的实际 body bytes 计算 RFC 9530 所需的 SHA-256 `Content-Digest`，显式设置最终 `Content-Type`/`Content-Encoding`，再构造最终 `Request` 并断言 URL、method 和已覆盖 headers 与 challenge 输入完全一致。大 body 不复制到 WASM；WASM 只接收 32-byte digest 和协议字段。
6. Worker 使用当前 CSRF token 与 `Origin` 语义，通过配置的可信 issuer 获取与该冻结请求绑定的 challenge，验证 purpose、profile、policy version、audience、期限、time step 和字段长度。CSRF token 的 provision、rotation 和 header 名由 browser security profile 冻结，SDK 不记录、不传给 WASM；客户端回显字段只作一致性输入，服务端仍是权威来源。
7. WASM 用固定 typed-field 顺序构造请求上下文 hash 和 RFC 6287 OCRA DataInput。Worker 把 DataInput 交给 WebCrypto HMAC key；WASM 校验 32-byte HMAC 输出并编码为 43 字符 base64url POTP response。
8. WASM 以同一最终请求和 POTP 字段构造 RFC 9421 signature base/`Signature-Input`。Worker 调用 WebCrypto P-256 签名，WASM 校验 64-byte P1363 结果并序列化 `Signature`。
9. Worker 再次校验最终 `Request` 的 covered components，以 `credentials: "include"` 和 `redirect: "error"` 向同源 Gateway/BFF 发送。cookie 由浏览器处理，Worker 和业务 UI 均不读取 session 原文。
10. Gateway/SCO Auth 必须按实际接收的 rewrite 前请求重新计算、验证并原子消费 challenge。Worker 生成的内容从不替代服务端验证。

对网络超时、未知提交结果和非幂等请求，仍遵循 SDK 重试规则：不得自动取得新 challenge 后静默重放可能已提交的业务操作。

## 5. Rust/WASM 模块设计

建议在未来实现中保持两个 Rust crate：

| crate | 编译目标 | 职责 | 依赖约束 |
| --- | --- | --- | --- |
| `sco-protocol-core` | native test target + `wasm32-unknown-unknown` | 纯协议编码、验证、摘要输入和 Structured Field 序列化 | 不依赖 DOM、Fetch、IndexedDB、`web-sys` 或服务端存储类型 |
| `sco-protocol-wasm` | `wasm32-unknown-unknown` | 版本化 WASM adapter、`Uint8Array`/结构化输入转换、错误映射 | 只调用 `sco-protocol-core`；不实现密码密钥、网络或持久化 |

浏览器适配层建议使用 `wasm-bindgen` 面向 `web` target 生成最小 JS glue。`wasm-pack`、`wasm-bindgen`、`wasm-opt` 和 Rust toolchain 必须在锁定版本、`Cargo.lock`、SBOM 和可复现 CI 构建中管理；它们是后续实现依赖，不因本设计文档而隐式加入当前仓库。

建议 ABI 只公开少量版本化、数据导向的函数，名称与 schema 在协议参数冻结后确定：

| 建议能力 | 输入 | 输出 | 密钥边界 |
| --- | --- | --- | --- |
| ABI/version 查询 | 无 | ABI、协议和构建版本 | 不涉及秘密 |
| POTP context 编码 | 已校验的公开请求/challenge 字段和 32-byte content digest | request context hash、OCRA DataInput | 不接收 seed |
| POTP response 编码 | 固定 32-byte HMAC 输出 | 43 字符 base64url response | 不计算 HMAC |
| signature material 构造 | 冻结的 RFC 9421 components、签名参数和认证字段 | signature base、`Signature-Input` | 不接收 private key |
| signature 序列化 | 固定 64-byte P1363 signature | Structured Field `Signature` value | 不签名 |

adapter 接口必须使用显式字段和 bytes，不接收任意 JSON 拼接、完整 URL 字符串或业务对象。它必须拒绝未知字段、重复字段、错误类型、错误长度、非 ASCII 的受限 ID、未允许的算法/profile、错误 P1363 长度和不符合固定顺序的输入。沿用 POTP profile 的单字段上限 8192 bytes、field name 上限 64 bytes；另设可审计的总协议输入和 Worker 缓冲上限，避免攻击者利用 WASM 分配放大资源消耗。

Rust 核心使用安全 Rust 为默认，任何 `unsafe` 必须单独审计并在设计评审中说明。生产构建应使用 panic abort、去除不必要调试符号、禁用 production source map 或将其置于受控调试发布中，并可使用经过锁定版本的优化器裁剪产物。上述措施只减少实现暴露和包体积，不能作为抵御有能力客户端的安全控制。

## 6. Worker API 与能力收敛

Worker 对业务层暴露的 API 应以认证业务流程为粒度，例如初始化、enrollment、login、受保护请求、refresh、logout、rotation 和 revoke；不暴露原始 key、seed、通用签名、通用 HMAC、任意 fetch 或任意 header 覆盖接口。

`request-protected` 请求必须由 Worker 自己完成以下操作：

- 选择已允许的相对目标路径、方法和请求 body 模式。
- 生成冻结 body bytes 和 `Content-Digest`。
- 获取并校验 server-selected challenge。
- 调用 WASM 和 WebCrypto 完成 POTP/signature。
- 写入只能由 SDK 管理的认证 headers，并拒绝应用层预置、重复或覆盖它们。
- 使用同一份冻结数据发送请求，按 policy 处理响应和重试。

这能减少普通业务代码误用凭据的机会，也阻止“签名 A，发送 B”的本地接口误配。它不能阻止已执行的同源恶意脚本调用高层操作、读取 origin-scoped key handle 或自行使用 WebCrypto；对这类风险仍需要独立 auth origin、严格 CSP、Trusted Types、依赖审计、CSRF 和风险策略。Worker 不应被描述为独立安全进程或 XSS 沙箱。

Dedicated Worker 按页面实例创建，多标签页会共享 cookie 和 IndexedDB，但不共享 Worker 内状态。refresh、logout、seed/context rotation 和 credential rotation 必须使用 Web Locks 或等价的可审计跨标签页 single-flight 锁，并通过 BroadcastChannel 或版本化存储事件传播结果；锁不可用或结果不确定时，不并发发起第二次 rotation/refresh，避免触发 reuse detection。普通 request challenge 仍按请求独立，不跨标签页复用。

## 7. 静态资源、CSP 与发布

WASM、glue 和 Worker 都属于 `public-static`，但必须作为一个不可拆分的版本发布单元：

- 使用内容哈希文件名和版本化 asset manifest，WASM/glue/Worker/ABI manifest 必须引用同一 build ID。该机制用于原子发布、缓存一致性和误配置检测；若 Worker、manifest 与 WASM 均由已失陷的同一 origin 替换，它不提供独立信任锚。
- 静态服务器为 `.wasm` 返回 `Content-Type: application/wasm`、`X-Content-Type-Options: nosniff` 和长期 immutable cache；HTML/bootstrap manifest 使用短缓存或 `no-cache`，以便原子切换到新 build。
- 发布保留上一版本的 content-hashed asset，防止旧 HTML 或 Service Worker 引用的资源被提前删除；不得用未版本化 URL 覆盖同名 WASM。
- CI 对 Rust source、`Cargo.lock`、生成的 WASM、glue 和 asset manifest 产生 SBOM、校验和与发布签名记录。部署系统验证产物来源，浏览器运行时不把“产物混淆”视为完整性证明。
- 页面 CSP 保持最小化。需要 WebAssembly 编译时使用 `script-src 'self' 'wasm-unsafe-eval'`，不得改为 `'unsafe-eval'`；同时限定 `worker-src 'self'`、`connect-src` 为受控 issuer/API、`object-src 'none'`、`base-uri 'none'`，并启用 `require-trusted-types-for 'script'` 和受控 Trusted Types policy。默认同源拓扑使用 `frame-ancestors 'none'`；若采用独立 auth-origin iframe，则必须只允许明确的业务 origin 并单独评审，不能使用通配符。
- content-hashed Worker 脚本响应必须单独返回 Worker 执行上下文的 CSP，限制其 `script-src`/WASM 编译、`connect-src`、导入和其他可用资源；页面的 `worker-src` 只控制 Worker 从哪里创建，不能替代 Worker 自身响应上的策略。具体指令和浏览器支持矩阵在 P0 原型中验证后冻结。
- 不因 WASM 引入 `blob:`、任意 CDN、内联脚本或宽泛 `connect-src`。如未来构建工具要求这些能力，必须先进行单独安全评审。

是否使用 Service Worker、Cross-Origin Isolation 或 `SharedArrayBuffer` 不属于首版前置条件。首版不依赖它们，以免为 WASM 引入额外缓存、跨源和部署复杂度。

## 8. 故障、兼容性与降级策略

| 场景 | SDK 行为 | 安全结论 |
| --- | --- | --- |
| WASM/glue/manifest 无法加载、MIME 错误或 build/hash 不一致 | 禁用受保护操作，返回稳定的客户端初始化错误 | fail-closed；只检测加载/缓存一致性，不声称抵御 origin 失陷 |
| ABI、protocol/profile 或 asset build ID 不匹配 | 拒绝初始化并要求部署版本一致 | 防止混用旧 ABI 产生错误签名 |
| WASM trap、panic、超出输入限制或结构化校验失败 | 销毁本次操作状态，必要时终止 Worker；不得发送部分认证请求 | fail-closed，不复用旧 challenge |
| WebCrypto、non-extractable key 或受控存储不可用 | 不建立/不恢复 protected session，进入重新 login/enrollment 或明确不支持状态 | 不降级为导出密钥或普通 storage |
| challenge、body、编码或 route 不在冻结支持矩阵 | 在本地拒绝并记录脱敏诊断 | 不自行改写或猜测协议字段 |
| 浏览器不支持受控 WASM/WebCrypto 基线 | 服务端/SDK 明确报告不支持；不能为 `request-protected` 静默使用弱 profile | route policy 仍由服务端选择 |
| public-static WASM 不可用 | 公开页面可按产品策略展示降级 UI；受保护工作流不可继续 | 静态可用性不改变认证保证 |

纯 TypeScript 可以作为独立 conformance oracle、测试夹具、开发诊断实现，或者经单独发布和评审的客户端实现。配置为 Rust/WASM 的生产 SDK 不能在单次操作失败后透明切换实现，因为这会掩盖 ABI、缓存或供应链故障；但实现语言不是 wire authentication factor，服务端也不能仅凭相同 proof 区分 Rust/WASM 与 TypeScript。只要后备实现生成完全相同且通过 conformance 的 proof，就沿用同一 server-selected route profile；如果兼容模式要改变 proof 或安全语义，才必须定义独立 profile 和威胁模型。

## 9. 测试、性能与安全门禁

进入生产实现前至少完成：

- Go 与 Rust 独立实现对 OCRA DataInput/response、typed-field、Content-Digest、RFC 9421 signature base/`Signature-Input`、P1363 解析和 Structured Field 向量产生一致结果；浏览器 TypeScript/WebCrypto 集成再通过同一份向量。ECDSA 签名生成不要求跨运行时字节相等，因为 nonce 可以不同；测试应验证每个 64-byte P1363 signature，或对固定给定 signature bytes 验证序列化。
- native Rust test target 与 `wasm32-unknown-unknown` target 对所有向量输出一致，防止 adapter 或目标平台差异。
- 浏览器集成测试覆盖 Worker 生命周期、non-extractable HMAC/P-256 key、同源脚本读取 key handle 的剩余风险、seed import/confirm、CSRF/Origin、cookie 协作、prepared/final `Request` 一致性、redirect 拒绝、跨标签页锁、WASM ABI 失配、WASM trap、资源 MIME、缓存版本切换、页面与 Worker CSP。
- 对 query、重复 header、压缩、body 上限、Unicode、代理 rewrite、P1363/DER 混用、挑战重放和并发消费运行拒绝向量；不能依赖 WASM 掩盖服务端实现差异。
- 对 production artifact 做依赖审计、SBOM、许可证、漏洞扫描、校验和、source map 策略和供应链签名检查。
- 对 WASM 初始化、Worker 往返、body digest、OCRA 输入、P-256 签名和端到端 challenge 流程分别测量 p50/p95/p99，并与不使用 WASM 的测试基线对比。WASM 的采用理由是协议一致性和可维护的边界，不预设性能必然更好。
- 安全评审明确验证：同源 XSS 仍可调用高层认证 Worker；WASM 和 non-extractable key 只限制导出与实现暴露，不能作为该风险的闭环控制。

## 10. 分阶段实施建议

1. **P0 设计与向量**：冻结安全参数、浏览器支持基线、ABI schema、输入上限、CSP、asset manifest 和 Go/Rust 测试向量；不发布运行时 API。
2. **原型**：实现最小 Rust protocol core、WASM adapter 和 Dedicated Auth Worker，只覆盖 seed import/confirm 与一条 `request-protected` 路由，并测量兼容性和性能。
3. **最小纵向闭环**：与测试 IdentityProvider、内存存储、一个 Gateway 和 Go 服务端验证器联调，证明成功、过期、篡改、重放和依赖失败行为。
4. **生产发布**：锁定 Rust/toolchain/依赖、建立可复现构建和静态资源原子发布，完成 CSP/Trusted Types、SBOM、浏览器矩阵和外部安全评审。

本文件补充而不取代 [SDK、网关与部署运维设计](05-sdk-gateway-deployment.md)、[安全、密码学与威胁模型](03-security-crypto.md) 和 [POTP 动态令牌 Profile](06-potp-dynamic-token-profile.md)。协议参数、错误码和 ABI 的最终权威来源仍必须是版本化的机器可读安全参数表、schema 和 conformance vectors。
