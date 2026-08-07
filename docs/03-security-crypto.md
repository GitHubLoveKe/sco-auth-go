# SCO 安全、密码学与威胁模型

## 1. 安全目标

SCO 的安全目标不是“让任何请求都带一个字符串”，而是保证以下性质：

1. 只有持有客户端证书对应私钥的一方才能生成有效的证书签名。
2. 只有持有有效 POTP seed 且拥有服务端 challenge 的一方才能生成有效动态 token。
3. 两种证明只对指定的 tenant、audience、session、HTTP 请求和短时间窗口有效。
4. session、certificate credential、POTP context 和用户 OTP factor 可以独立撤销和轮换。
5. 认证失败、策略拒绝和基础设施故障不会被混淆成可绕过的成功状态。
6. 安全事件可以在不暴露秘密的前提下被审计和关联。

## 2. 威胁模型

### 2.1 保护对象

- 用户、服务账号和租户身份。
- 客户端证书私钥、session token、POTP seed、用户 OTP seed、恢复码。
- 请求内容、资源授权决策和下游身份上下文。
- credential、session、challenge 的状态和撤销信息。
- 审计日志中的身份与操作轨迹。

### 2.2 对手能力和边界

假设攻击者可能：

- 窃取或猜测密码，尝试暴力登录和账号枚举。
- 复制合法请求、篡改 header/path/body，或利用代理差异重放。
- 窃取 session token、OTP seed 或客户端配置。
- 控制部分网络、反向代理、网关节点或某个下游服务。
- 并发提交同一 challenge，利用 Redis 竞态或重试逻辑。
- 观察错误码、时间差、日志和指标，推断账号或 credential 状态。

不假设 SCO 能抵抗已经完全控制客户端运行环境的攻击者。若私钥在终端被导出、浏览器被恶意脚本完全控制或操作系统被攻破，必须通过撤销、重新 enrollment、设备隔离和风险策略止损，而不是依赖协议魔法恢复安全。

## 3. 威胁与缓解措施

| 威胁 | 风险 | 缓解措施 |
| --- | --- | --- |
| 静态签名重放 | 攻击者复制合法签名 | 每次使用服务端一次性 challenge；证书签名和 POTP 都绑定 method/path/query/body/audience |
| challenge 猜测 | 伪造请求 | CSPRNG 生成至少 128 bit，推荐 256 bit；短 TTL；限流 |
| challenge 并发消费 | 同一请求执行多次 | 校验后原子 compare-and-consume；按 challenge 记录审计 |
| 代理规范化差异 | 签名绕过或请求走私 | 统一 authority/path/query/body digest；拒绝歧义编码、重复头和不可信转发头 |
| session token 泄露 | 冒用会话 | HTTPS、HttpOnly cookie 或安全存储、服务端只存 hash、证书签名 + POTP proof、短 idle/absolute TTL、撤销 |
| session fixation | 登录前 token 被升级 | 登录成功总是创建新 session；不复用匿名或旧 session |
| 证书私钥丢失或被盗 | 长期冒用 | 客户端不可导出存储、证书 credential 状态机、轮换/撤销、重新 enrollment 和恢复流程 |
| POTP seed 泄露 | 生成动态 token | 必须同时拥有证书签名；context 撤销、KMS 保护、一次性 provision、禁止日志 |
| 用户 OTP seed 泄露 | 生成二次认证码 | 独立 factor、KMS 加密、step-up 目的绑定、轮换/锁定和审计 |
| POTP/challenge 重放 | 动态 token 被重复使用 | OTP time window 只限制有效期；token 仍必须绑定服务端 nonce，并在验证后原子消费 nonce |
| TOTP 窗口重放 | 一个时间窗内重复使用 | 用户 factor 原子记录已接受 timestep；step-up token 一次性、短期、动作绑定 |
| 密码暴力 | 账号接管 | IdP/密码哈希策略、IP+账号+设备限流、渐进延迟、锁定和告警；错误信息泛化 |
| 账号枚举 | 辅助后续攻击 | 登录相关失败使用统一外部错误；细节只进受控审计 |
| mTLS 证书伪造 | 伪造设备通道 | 私有 CA/受信链、clientAuth EKU、短期证书、撤销检查、内部链路认证 |
| 网关身份头伪造 | 下游信任错误身份 | 边缘剥离同名头；只注入内部可信响应；服务间 mTLS 或证书签名上下文 |
| Redis 故障降级 | 绕过 session/撤销 | 受保护路由 fail-closed；明确健康检查和摘流策略 |
| 错误重试重放 | 非幂等操作重复 | SDK 区分幂等性；业务使用 idempotency key；已消费 challenge 不恢复 |
| 日志泄露 | 二次接管 | 敏感字段默认 redaction；禁止 token、seed、密码、私钥、原始签名和完整 body |
| 配置降级 | 运营误关安全校验 | 安全配置 allowlist、启动时校验、生产 profile 禁止 HTTP 和关闭验签 |
| 供应链/SDK 被篡改 | 大规模密钥泄露 | 依赖锁定、签名发布、SBOM、最小权限、版本升级和安全公告机制 |

## 4. 密码学基线

### 4.1 证书应用签名

- 首选使用客户端证书对应的 Ed25519 私钥，密钥长度和签名格式使用成熟库的标准实现。
- 需要广泛 WebCrypto/P-256 兼容时支持 ECDSA P-256 证书；明确签名编码，避免 DER 与 IEEE P1363 混用。
- RSA-PSS 仅作为兼容选项，明确最小模长和 hash；不接受 RSA PKCS#1 v1.5 作为新 credential 默认算法。
- 服务端使用算法 allowlist，拒绝客户端自报算法、`none`、弱曲线和未知曲线。
- 摘要使用 SHA-256 或更强标准摘要；不使用 MD5、SHA-1 或自定义快速 hash。

### 4.2 随机数

以下值必须来自操作系统或 HSM 提供的 CSPRNG：

- 客户端证书私钥。
- challenge value、session token、refresh token、enrollment secret、恢复码。
- POTP seed、用户 OTP seed 和服务端加密 nonce。

UUID、雪花 ID、时间戳和计数器可以作为索引或追踪标识，但不能单独承担不可预测性。

### 4.3 哈希与密钥派生

- 公钥/证书 thumbprint 用于标识和绑定，不是秘密，不能单独作为 seed 或 token 的密钥材料。
- session token 采用足够长的随机值；服务端保存带域分离的 SHA-256/HMAC hash，数据库泄露时不能直接登录。
- POTP seed 可以由 KMS/HSM 强密钥通过 HKDF/HMAC 派生，证书 thumbprint、tenant、随机 salt 和 context 只作为域隔离上下文；不能直接使用 `hash(public_key_hash || salt)`。
- 用户 OTP seed 与 POTP seed 使用独立的随机/派生域、KMS key version 和 generation。
- KDF 使用经过审查的 HKDF 等标准，并记录上下文、版本和参数；密码存储才使用 Argon2id 等密码哈希方案。

## 5. Credential 生命周期

### 5.1 状态机

```text
pending -> active -> rotating -> active
   |         |          |
   +------> revoked <---+
              |
            expired
```

- `pending`：证书/公钥已提交但尚未完成 proof-of-possession 或审批。
- `active`：可用于 challenge、POTP context 绑定和请求签名。
- `rotating`：新旧证书和 POTP context 在有限窗口内按状态机协作，不代表永久双活。
- `revoked`：不可恢复使用，只能重新 enrollment。
- `expired`：超过有效期，需要按策略重新 enrollment。

### 5.2 私钥存储策略

| 客户端 | 首选存储 | 禁止做法 |
| --- | --- | --- |
| 浏览器 | WebCrypto non-extractable key、受控 IndexedDB | localStorage、URL、明文 cookie、普通 JSON 配置 |
| iOS/Android | Keychain/Keystore/硬件-backed key | SharedPreferences、日志、可导出备份 |
| 桌面端 | OS credential vault、TPM/Secure Enclave | 用户目录明文文件、命令行参数 |
| 服务间 SDK | 云 KMS、HSM、工作负载身份或受限文件权限 | 镜像内置私钥、环境变量长期明文、源码仓库 |

SDK 默认只暴露 `sign()`，不暴露 `exportPrivateKey()`。确需导出时必须由调用方显式选择，并由平台适配器决定是否支持。

### 5.3 丢失和恢复

服务端不保存私钥副本。丢失私钥时的正确流程是：

1. 使用另一活跃 credential、OTP、外部 IdP 或管理员恢复完成强认证。
2. 撤销丢失 key 和其关联 session。
3. 生成新 key，完成 enrollment 和审计。
4. 通知用户并检查异常登录、IP、设备和权限变更。

不允许通过“找回私钥”或把公钥改回旧值来恢复。

## 6. OTP 安全规则

### 6.1 POTP

- POTP seed 推荐 256 bit，首选由服务端 CSPRNG 生成并用 KMS envelope encryption 保护；若使用确定性派生，则由 KMS/HSM 强密钥结合证书 thumbprint、随机 salt 和 context 通过 HKDF/HMAC 派生；不能直接使用 `hash(public_key_hash || salt)`。
- POTP token 由 `seed + server nonce + time_step + request context` 计算，固定长度且最低 128 bit 熵；不能只依赖时间戳。
- POTP token 可包含固定的 `time_step`/时间窗口；时间窗口负责过期，不能取代 nonce 的一次性消费。
- POTP 必须与证书私钥签名同时验证；challenge 成功后原子消费，context 可独立撤销和轮换。
- seed 只在强认证后的 provision 流程一次性下发，客户端放入平台安全存储；禁止日志和普通响应返回。

### 6.2 用户 OTP

- 用户 OTP 使用独立 seed、factor ID、generation 和失败计数；不能复用 POTP context。
- 首版建议 RFC 6238 TOTP，时间步长 30 秒，容差最多一个窗口；更大容差必须有风险理由和监控。
- 每个 factor 保存 `last_accepted_counter`，更新必须原子化，防止同一 code 并发复用。
- OTP 验证成功只授予带目的和资源范围的短期 step-up，不自动提升所有 API 权限。
- 连续失败触发 factor 级限流和锁定；恢复码只显示一次、哈希存储、单次消费。
- 旧 seed overlap 只服务于明确迁移，超过截止时间自动撤销；不能长期接受两个 seed。

## 7. Session 与 Token 安全

### 7.1 Token 处理

- token 使用至少 256 bit 随机熵，客户端只在内存或平台安全存储中保存。
- 浏览器 session 使用 Secure/HttpOnly/SameSite cookie；跨站场景使用独立 CSRF 保护。
- 原生 SDK 使用 Authorization bearer，但请求仍必须携带证书签名和 POTP proof；单独拥有 bearer 不应绕过 credential policy。
- refresh token 轮换并检测 reuse；密码重置、credential 撤销、管理员注销触发关联 token family 失效。
- 禁止在 query、Referer、异常栈、访问日志、指标标签和 tracing baggage 中放 token。

### 7.2 时间策略

- idle timeout 只表示无活动过期，不能替代 absolute timeout。
- 续期更新应有最小间隔，避免每个请求都写存储。
- 服务端使用单调时钟处理本地间隔，使用同步墙上时钟生成审计和协议时间。
- 时钟偏差、闰秒、夏令时不应影响 TOTP 之外的过期判断；协议时间统一 UTC。

## 8. TLS 和 mTLS

### 8.1 HTTPS

- 生产入口使用受信服务端证书、TLS 1.2+，优先 TLS 1.3。
- 禁用弱密码套件、过期协议和不验证服务端证书的 SDK 配置。
- 证书 pinning 只作为可选运维策略，必须有轮换和紧急替换方案，不能默认造成不可恢复的锁死。

### 8.2 mTLS

- mTLS 证书是连接层设备/工作负载证明，证书私钥签名和 POTP 是请求层证明，二者分开轮换。
- 证书必须限制用途（`clientAuth`）、颁发者和有效期；服务端校验链、SAN、serial、revocation 状态。
- 在 TLS 终止代理之后，只有经认证的内部链路可以传递证书指纹和验证结果。
- 证书指纹用于绑定和审计，不直接映射为用户权限；权限仍由 subject 和 policy 决定。

## 9. 浏览器和 SDK 特有风险

- 浏览器私钥不可防止 XSS 在用户会话中调用签名操作，因此必须配合 CSP、Trusted Types、依赖审计和严格的 origin/CSRF 策略。
- SDK 不应自动接受服务端下发的任意 endpoint、算法或证书；发现文档只能在可信 issuer 下使用。
- 签名失败、过期和网络超时要区分可恢复与不可恢复状态，避免自动重试造成业务重复。
- 回调、日志和异常对象必须清理 Authorization、cookie、签名和 seed。
- 服务器返回的身份上下文只传递稳定 ID、租户、认证级别和策略需要的 claims，不传密码、secret 或完整公钥材料给下游业务（除非明确需要）。

## 10. 限流和风控

至少设置以下维度的限流：

- 登录：IP、tenant、账号规范化值、credential/kid、设备。
- challenge：IP、session、subject、audience 和 endpoint。
- 签名失败/POTP 重放：credential、session、POTP context、来源网络和路由。
- 用户 OTP：factor、subject、IP 和 step-up purpose。
- enrollment/rotation/recovery：subject、管理员、IP 和全局配额。

限流响应使用 `429` 和必要的 `Retry-After`，但不要用不同延迟或错误文本暴露账号存在性。风险事件可要求重新登录、OTP、管理员审批或撤销所有 session。

## 11. 审计、日志和隐私

### 11.1 可记录字段

- `request_id`、时间、事件类型、tenant、subject/kid/sid 的不可逆标识或受控 ID。
- 结果业务码、资源/动作、认证级别、策略版本、来源网络摘要、mTLS 证书指纹摘要。
- challenge/POTP replay、credential/context 变更、session 撤销、用户 OTP failure 等安全事件。

### 11.2 禁止记录字段

- 密码、证书私钥、session token、refresh token、POTP/user OTP seed、恢复码。
- 完整 Authorization/cookie、原始签名、POTP token、challenge 明文。
- 未经数据分类和脱敏的请求 body、个人敏感信息。

审计写入失败的处理按事件等级区分：高价值安全变更可以阻断操作，普通数据面请求记录指标并告警；规则需在实现前固化，不能由开发者临时决定。

## 12. 安全不变量

实现和测试必须持续保证：

- 没有有效证书私钥签名和 POTP proof，不能创建或刷新绑定 credential 的 session。
- challenge 只能在其 purpose、audience、session、kid、POTP context 和请求摘要完全匹配时消费。
- challenge 消费最多成功一次，即使多个实例并发处理。
- revoked/expired credential、session、OTP factor 不能通过缓存恢复为 active。
- 未认证的客户端头不能决定下游 subject、tenant、roles 或 auth level。
- 任何生产入口不能通过配置静默降级到 HTTP、关闭签名校验或绕过撤销检查。

## 13. 安全验证清单

在首版发布前至少完成：

- 签名向量测试：每个允许算法、错误编码、错误曲线和边界时间。
- 重放和并发测试：同一 challenge 多线程、多实例、网络重试。
- canonicalization 测试：代理路径改写、query 排序、重复 header、body digest、chunked body。
- session 测试：fixation、idle/absolute expiry、refresh reuse、撤销传播。
- POTP 测试：固定长度/熵、context 派生、challenge 重放、并发消费和轮换；用户 OTP 测试窗口、重复 timestep、恢复码单次消费。
- mTLS 测试：错误 CA、SAN/EKU、过期/撤销证书、TLS 终止和可信转发。
- 故障测试：Redis/KMS/CAM/IdP 不可用时是否 fail-closed，是否产生可识别告警。
- 安全审计：依赖、密钥管理、日志脱敏、威胁建模和外部渗透测试。
