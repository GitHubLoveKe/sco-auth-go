# SCO 架构评审与设计决策

## 1. 文档定位

本文基于仓库根目录的 `sco架构.md` 草案进行评审，记录当前方案的优点、风险和后续设计采用的基线。仓库目前处于方案设计阶段，尚无可供兼容的接口、数据格式或线上行为，因此以下决策以安全性、可实现性和后续演进能力为优先。

## 2. 目标与边界

### 2.1 目标

- 为浏览器、移动端、桌面端和服务间调用提供统一的密钥证明和会话认证能力。
- 让每个受保护请求都能绑定到明确的会话、密钥、服务受众和请求内容。
- 支持 Nginx、APISIX 等网关作为策略执行点，认证服务作为统一验证点。
- 支持 HTTPS、mTLS 和多语言 SDK，同时保留安全的默认值。
- 提供可审计、可撤销、可轮换的密钥、OTP 和会话生命周期。

### 2.2 非目标

- SCO 本身不替代完整的用户目录、权限管理、风控系统或企业 CA。
- SCO 不保存客户端私钥，也不承诺在客户端设备被完全攻破后继续保护身份。
- SCO 不自定义新的密码学算法，不把“哈希 + 随机数”称为加密或证书机制。
- HTTP 不作为生产认证传输协议；仅允许受控的本地开发场景。

## 3. 原始草案逐项评审

| 草案项 | 结论 | 主要问题 | 设计调整 |
| --- | --- | --- | --- |
| 客户端生成密钥对 | 保留 | 未定义算法、存储位置、密钥标识和丢失恢复 | 默认 Ed25519；需要浏览器兼容时支持 P-256；私钥只进入平台安全存储；使用 `kid` 和公钥指纹管理 |
| 登录携带公钥并签名 | 部分保留 | 新公钥尚未与账号建立信任关系，单独验签不能证明账号归属 | 先由服务端签发登录 challenge；验签后再以密码或外部 IdP 完成绑定；已有密钥必须匹配已登记记录 |
| 由公钥哈希和盐派生 OTP seed | 有条件保留 | 公钥 hash 和 salt 本身不是秘密，直接拼接哈希后任何人都能重算 | 首选服务端 CSPRNG 生成并 KMS 保护 seed；如需派生则用 KMS/HSM 强密钥作 HKDF/HMAC 输入，公钥 hash、salt、tenant 和 context 只做域隔离；客户端只接收最终 seed |
| OTP + nonce + 私钥签名 | 保留并分层 | 三种材料的用途没有分开；时间 OTP 不能天然防止窗口内重放 | 每请求由 challenge 派生固定长度 POTP 动态 token，并与客户端证书私钥签名同时验证；用户二次 OTP 使用独立 factor |
| Redis 匹配 nonce | 保留思路 | “匹配”方向、TTL、原子消费、绑定字段未定义 | challenge 使用随机值，服务端保存哈希；校验和消费必须原子化，并绑定会话、密钥、受众和请求摘要 |
| nonce 使用雪花算法 | 不采用 | 雪花 ID 适合唯一性，不适合不可预测性；时间和序列可能泄露 | 使用操作系统 CSPRNG 生成至少 128 bit 的 challenge value；ID 与 value 分离 |
| seed 允许 1~2 周期重叠 | 有条件保留 | 没有区分 POTP context、用户 OTP factor、轮换触发和并发 | POTP 以 context/generation 轮换；用户 OTP 才使用时间窗口 overlap；新材料首次成功后撤销旧材料 |
| session 滑动窗口 | 保留并补充 | 只有滑动过期会造成无限存活和 Redis 写放大 | 同时设置 idle timeout、absolute timeout、续期最小间隔、版本号和撤销机制 |
| 支持 Nginx/APISIX 认证接口 | 保留 | 网关如何获取原始方法、路径、查询和 body 摘要未定义；客户端头可被伪造 | 网关作为 PEP，认证服务作为 PDP；统一 canonical request；网关剥离外部身份头，内部链路使用可信认证 |
| 多语言 SDK | 保留 | 如果把传输、密钥、会话和重试写死，容易泄露密钥或错误重放 | 抽象 `KeyStore`、`Signer`、`Transport`、`SessionStore`、`Clock`；SDK 隐藏 challenge 往返但不隐藏安全策略 |
| 返回状态码清单 | 必须补充 | HTTP 状态和业务码没有边界；错误详情可能导致账号枚举 | 采用稳定的 `SCO-xxxx` 业务码、统一错误 envelope、`request_id` 和可控 `Retry-After` |
| HTTPS、mTLS、HTTP、TLS 模式 | 需要澄清 | TLS 是传输保护，证书不等于应用签名密钥；HTTP 下无法安全传送密码、session 或 seed | 生产强制 TLS 1.2+，优先 TLS 1.3；mTLS 是额外设备/通道信任；HTTP 仅 localhost 开发且 SDK 默认拒绝 |
| SDK 灵活配置 | 限制自由度 | 允许关闭验签、放宽时钟、降级到 HTTP 等配置会形成安全后门 | 只开放经过校验的策略配置；不允许通过普通运行时配置关闭核心校验 |

## 4. 核心设计决策

### 4.1 三个字母的准确含义

SCO 继续保留原命名，但将含义规范为：

- **S - Session**：只负责会话状态、过期、刷新、撤销和策略上下文，不单独作为设备身份凭据。
- **C - Certificate/Credential**：客户端持有 X.509 证书对应的私钥并执行签名；证书承载公钥和信任链，证书本身不能签名。
- **O - One-time proof / OTP**：请求级别使用 POTP 动态 token；用户二次认证使用完全独立的 OTP factor。

### 4.2 默认认证链路

1. 客户端生成或加载证书及对应私钥，私钥不离开 `KeyStore`。
2. 服务端为 POTP context 生成独立随机 seed（或用 KMS/HSM 强密钥按 context 派生），通过安全 enrollment provision 给客户端；客户端不需要知道 seed 的生成方式。
3. 服务端为登录或请求签发短 TTL、一次性、上下文绑定的 challenge。
4. 客户端根据 seed、服务端 nonce 和 time window 生成固定长度 POTP 动态 token，同时使用证书私钥签署同一 HTTP 请求上下文。
5. 登录时额外验证密码或外部身份提供方结果；首次证书登记必须经过明确的 enrollment 策略。
6. 服务端创建 opaque session；session 只维持会话生命周期，并引用 credential/POTP context，不保存或替代其秘密证明。
7. 网关或服务端验证 session、证书链/签名、POTP、challenge、传输绑定和授权策略；高风险动作再触发独立的用户 OTP。

### 4.3 安全优先级

当易用性、兼容性和安全性发生冲突时，默认顺序为：

1. 不泄露私钥、session token、OTP seed。
2. 不接受可预测或跨上下文重放的证明。
3. 不因网关缓存、重试或代理改写破坏签名语义。
4. 再通过 SDK 预取 challenge、批量请求和平台密钥存储改善性能。

## 5. 必须在实现前冻结的决策

- 身份源：本地账号密码、OIDC/OAuth 外部 IdP，还是两者均支持。
- 默认签名算法：Ed25519，还是以 WebCrypto 兼容性更好的 P-256 为首选。
- session 形态：浏览器 HttpOnly cookie、原生客户端 opaque bearer，还是两者并行。
- POTP 是否每个受保护请求都必需，是否允许低风险路由只使用证书签名。
- POTP seed context 是每个 session、每个 session family，还是按 credential generation 创建。
- POTP 固定长度、字符集和最低熵；是否采用 RFC 6287 OCRA 兼容 profile。
- 多租户模型及 `audience`、资源和权限的命名规则。
- mTLS 的证书颁发方、轮换责任和网关终止 TLS 的位置。
- 用户二次 OTP 是否首版采用独立 RFC 6238 TOTP，还是另定义独立 user-potp profile。
- seed provision 是通过 TLS 一次性下发，还是增加 HPKE/共享秘密封装。
- session 和 challenge 的可用性目标、Redis 故障时的 fail-closed 策略。

在这些问题未冻结前，不应先定义会被外部依赖的稳定 API。

## 6. 风险分级

### 高风险，必须修正

- 仅从公钥哈希和公开 salt 直接派生 seed，未引入 KMS/HSM 强密钥或预置共享秘密。
- 使用雪花算法作为安全 nonce。
- 没有服务端 challenge 的静态签名登录或请求签名。
- 未定义签名覆盖的 HTTP 方法、路径、查询和请求体。
- 只依赖滑动过期且没有撤销、绝对过期和 session 轮换。
- 生产允许 HTTP 或不安全的 TLS 降级。

### 中风险，必须在协议设计中明确

- 新公钥的账号绑定与恢复流程。
- challenge 的原子消费和多节点时钟偏差。
- 网关转发身份头的信任边界。
- SDK 超时重试时对“请求是否已被消费”的处理。
- seed、证书和密钥轮换的并发状态机。

### 低风险，可在后续迭代

- challenge 预取和批量化。
- 硬件密钥证明、设备姿态和风险评分。
- 更丰富的管理员控制台和策略编排。

## 7. 结论

原草案适合作为方向说明，但不能直接作为协议实现依据。结合补充设想，后续设计以“证书私钥签名、服务端随机生成并由 KMS 保护 POTP（可选 KMS 派生）、服务端不可预测 nonce、独立用户 OTP、session 只负责会话状态、网关最小信任”为基线。详细架构见 [总体架构设计](01-system-architecture.md)、[认证协议与流程](02-protocol-flows.md) 和 [POTP 动态令牌设计](06-potp-dynamic-token-profile.md)。
