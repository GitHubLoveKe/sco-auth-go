# SCO 总体架构设计

## 1. 设计基线

SCO 是一个面向 API 和网关的认证组件。它负责证明“谁持有哪个 credential、以哪个 session、向哪个 audience 发起了什么请求”，输出可验证的认证上下文；业务资源授权不属于 SCO 核心。CAM 与网关的分层校验见 [CAM 与网关认证流水线](08-cam-gateway-auth-pipeline.md)。

### 1.1 默认安全基线

| 项目 | 基线 |
| --- | --- |
| 外部传输 | TLS 1.2 及以上，优先 TLS 1.3；生产禁用明文 HTTP |
| 请求证明 | 服务端随机 nonce + POTP 动态 token + 客户端应用签名；mTLS 使用 client certificate 私钥，普通 Web 使用 WebCrypto/WebAuthn profile |
| 默认签名算法 | Ed25519；浏览器兼容策略可启用 P-256 |
| challenge | 至少 128 bit 随机值，TTL 建议 30~60 秒，成功后原子消费 |
| session | opaque 随机 token，服务端保存 token hash；只维护 subject/credential/context 关联和生命周期，不单独完成认证 |
| POTP | 固定长度动态 token；seed 首选由服务端 CSPRNG 生成并经 KMS 保护，证书 thumbprint/context 用于绑定；也可采用 KMS 派生 |
| 用户二次 OTP | 独立 factor；首版建议 RFC 6238 TOTP，仅用于登录/高风险 step-up |
| 密钥存储 | 客户端平台安全存储；服务端保存证书/公钥元数据，POTP 和用户 OTP seed 使用 KMS envelope encryption |
| 失败策略 | 认证依赖不可用时受保护资源默认 fail-closed |

## 2. 领域模型

SCO 将以下对象分开管理，不把所有字段塞进一个 session：

| 对象 | 作用 | 关键字段 | 生命周期 |
| --- | --- | --- | --- |
| `Tenant` | 隔离组织、策略和密钥空间 | `tenant_id`、状态、策略版本 | 长期 |
| `Subject` | 用户、服务账号或工作负载身份 | `subject_id`、外部身份、状态 | 长期 |
| `Credential` | 客户端证书及其非对称公钥记录 | `kid`、证书链/公钥、thumbprint、算法、状态、过期时间 | 可轮换、可撤销 |
| `Session` | 一次认证后的会话状态 | `sid`、token hash、subject、credential/context 引用、认证级别、idle/absolute expiry、版本；不保存 seed 明文 | 短期 |
| `Challenge` | 一次登录或请求 nonce 上下文 | `challenge_id`、value hash、purpose、audience、time step、请求摘要、TTL、消费状态 | 一次性 |
| `DynamicTokenContext` | POTP 动态 token 的 seed 和绑定上下文 | `context_id`、cert thumbprint、KMS key version、salt、generation、长度/字符集、请求计数/轮换阈值、状态 | 可轮换、可撤销 |
| `UserOtpFactor` | 用户二次认证因子 | 加密 seed、算法、周期/挑战策略、generation、last accepted counter、状态 | 可轮换、可撤销 |
| `Policy` | 认证约束 | 允许算法、TTL、step-up、设备和传输要求 | 版本化 |
| `AuditEvent` | 安全审计和追踪 | 事件类型、主体、结果码、request ID、时间、来源 | 持久、不可篡改优先 |

### 2.1 Credential 与证书的关系

`Credential` 的核心是客户端证书及其对应的签名公钥。X.509 证书承载公钥、颁发者、SAN 和 `clientAuth` 用途；真正执行签名的是证书对应私钥。服务端保存 `ClientCertificate` 的序列号、指纹、颁发者、有效期和绑定的 credential，不能把证书指纹直接当作用户身份。

### 2.2 Subject、设备和密钥

一个 subject 可以拥有多个设备和多个有效 credential；一个 credential 默认只绑定一个 subject。设备名称、平台信息和 IP 只能作为风控和审计属性，不应单独作为认证依据。

## 3. 逻辑组件

```text
                         +----------------------+
                         |  Identity Provider    |
                         |  本地账号 / 外部 IdP  |
                         +----------+-----------+
                                    |
                                    v
+-------------+       +------------+-------------+       +----------------+
| Client SDK  | TLS   | SCO Auth Service          |       | CAM / CA / HSM  |
| Web/Native  +------>+ Auth + auth policy           +------>+ cert/seed wrap  |
+------+------+       +------+---------+----------+       +----------------+
       |                       |         |
       | cert/app proof + POTP|         +------------------+
       v                       v                            v
+------+-------+       +------+-------+              +------+-------+
| Edge Gateway |------>| Session/     |              | SQL/Metadata |
| Nginx/APISIX | PEP  | Challenge KV  |              | Credential   |
+------+-------+      | Redis/HA      |              | Policy/Audit |
       |              +--------------+              +--------------+
       v
  Downstream APIs
```

### 3.1 Client SDK

- 生成、导入和轮换 credential；默认不导出私钥。
- 获取 challenge，使用 POTP context 生成动态 token，并用证书私钥生成标准化请求签名。
- 保存 session、POTP seed 和用户 OTP factor 的安全引用，避免把秘密写入日志或普通配置。
- 对可安全重试的请求自动重新获取 challenge；对未知提交结果不盲目重放。

### 3.2 SCO Auth Service

- 处理 discovery、登录、credential enrollment、session、challenge、POTP context、用户 OTP 和撤销。
- 验证证书链/签名、POTP、会话、传输绑定、请求上下文和基础认证凭据。
- 执行认证策略和 step-up 决策，向网关输出最小身份上下文；不执行业务资源授权。
- 记录安全审计，不向调用方返回敏感内部原因。

证书签发由独立 CAM（CA Manager）完成。SCO 作为 RA 负责请求码、用户/设备认证、CSR proof 和 CAM 调用，不持有 CA 私钥；客户端收到的是 CAM 签发的证书链，私钥始终留在客户端。

### 3.3 Edge Gateway（PEP）

- 终止外部 TLS 或转发到 SCO；使用 CAM trust bundle 预检 mTLS certificate，并提取真实的 method、authority、path、query 和 body digest。
- 将受保护请求交给 SCO 验证，按决策放行、拒绝或要求 step-up。
- 删除客户端伪造的身份头，仅注入来自可信内部响应的身份上下文。
- 不维护独立的用户密码、POTP seed 或私钥，不复制认证业务规则；只负责把可信验证结果传给下游。

### 3.4 外部授权适配边界

SCO 只返回认证是否有效、subject/tenant、credential、session、auth level、POTP context 和认证策略版本。资源、动作、角色和数据权限由网关、业务服务或独立 PDP 决定；SCO 可以提供认证事件和 step-up 结果供授权层消费，但不在核心路径内维护业务授权规则。

### 3.5 CAM（CA Manager）

- 管理 CA/HSM、证书 profile、签发、续期、吊销、trust bundle、CRL/OCSP 和审计。
- 仅允许 SCO/管理员通过内部 mTLS 和 service identity 调用，不接收用户密码、session 或 POTP seed。
- 向 Nginx/APISIX 发布签名、版本化 trust bundle 和撤销 feed；不进入普通请求数据面。

### 3.6 存储层

- **持久库**：Subject、Credential、Policy、POTP context 元数据、UserOtpFactor 元数据、审计索引和撤销记录。
- **Redis/等价 KV**：session、challenge、限流计数和短期撤销缓存；所有消费操作必须支持原子语义。
- **KMS/HSM**：POTP/user OTP seed 的派生或 envelope key、服务端签名密钥和高价值加密材料。
- 不把 Redis 当作唯一的 credential 真相源；不可恢复数据要有持久化和备份策略。

## 4. 信任边界

### 4.1 客户端到边缘

TLS 保护传输；原生/mTLS 客户端通过证书对应私钥、普通 Web 通过 WebCrypto/WebAuthn credential 证明持有密钥，并按策略提供 POTP 动态 token。浏览器场景要额外处理 XSS、CSRF、CORS 和密钥生命周期。

### 4.2 边缘到 SCO

必须使用服务间 TLS，生产建议 mTLS。网关向 SCO 提供的请求元数据必须来自网关实际解析结果，不能直接信任客户端同名头；如果使用内部头传递元数据，要限制来源并在链路上认证。

### 4.3 SCO 到存储和 IdP

使用最小权限服务账号、加密连接和明确的超时。密码校验应交给专门的身份源；SCO 不在日志、指标或错误中泄露原始凭据。

## 5. 两个工作平面

### 5.1 控制面

负责低频状态变更：

- 服务发现和策略读取。
- 登录和 session 创建/刷新/注销。
- credential 登记、确认、轮换、撤销和恢复。
- POTP context 和用户 OTP factor 的 enrollment、验证、轮换和撤销。
- 管理员操作和审计查询。

### 5.2 数据面

负责高频请求：

- 校验 session token 是否有效。
- 校验 challenge/nonce 是否属于当前 session、credential、POTP context、audience 和请求上下文。
- 验证证书链、应用层签名、POTP 动态 token 及可选 mTLS 绑定。
- 输出最小化认证上下文给网关/下游，供外部授权层使用。

控制面和数据面可以先部署为一个服务，但 API、权限和扩容指标要分开，避免高频验证拖垮登录和密钥管理。

## 6. Session 设计

### 6.1 推荐字段

```text
sid
token_hash
tenant_id
subject_id
kid
key_thumbprint
mtls_cert_thumbprint (optional)
token_context_id (reference only)
auth_level
issued_at
last_seen_at
idle_expires_at
absolute_expires_at
session_version
status
policy_version
```

### 6.2 生命周期规则

- 登录成功后创建新 session，绝不复用登录前的 session，防止 session fixation。
- 每次成功验证可延长 idle expiry，但不超过 absolute expiry。
- 只在达到续期间隔时更新 `last_seen_at`，并使用版本或原子条件避免并发覆盖。
- 证书/credential 撤销、POTP context 撤销、密码重置、权限降低、管理员强制下线时增加 session version 或直接撤销关联 session。
- refresh 时轮换 token；旧 token 进入短暂 reuse detection 状态，发现重复使用则撤销 token family。
- session token 不出现在 URL、日志、错误详情或下游身份头中。

### 6.3 建议初始策略

具体数值应由风险等级配置，首版可采用：普通 API idle 30 分钟、absolute 8 小时、管理操作 idle 10 分钟、challenge TTL 45 秒、时钟容差 30 秒。文档中的数值是默认建议，不是不可修改的协议常量。

## 7. 可用性和一致性

- challenge 消费、POTP context 状态检查、用户 OTP timestep 更新和 refresh token reuse detection 必须具备原子语义。
- Redis 集群故障时，受保护请求和登录默认拒绝；不能为了可用性接受无法检查撤销状态的证明。
- 证书/公钥缓存可以短期使用，但撤销传播必须有明确上限；高风险入口不得绕过实时撤销检查。
- 认证服务多实例无本地秘密状态；服务端签名密钥和 KMS 访问通过集中配置/密钥管理提供。
- 所有节点启用 NTP/时钟监控；时钟偏差超过阈值时主动摘流。

## 8. 分阶段交付边界

### MVP

- 单租户或简单租户字段。
- Ed25519 + P-256 二选一的明确 allowlist。
- 账号密码登录、证书 credential enrollment、opaque session、每请求 challenge + POTP + 证书签名。
- SCO-CAM 证书签发适配、证书链校验和基础撤销。
- Redis challenge/session、基础撤销、Nginx/APISIX 外部认证契约。
- 浏览器/原生 SDK 的最小接口和审计日志。

### 第二阶段

- 独立 RFC 6238 TOTP step-up、用户 OTP 轮换和恢复码；POTP context 轮换。
- OIDC/OAuth 外部 IdP、外部授权/PDP 集成、管理员 API。
- challenge 预取/批量化、设备风险策略和更丰富的密钥存储适配。

### 后续增强

- WebAuthn/passkey、硬件 attestation、短期客户端证书自动签发。
- 多区域 active-active、审计不可篡改存储和策略灰度发布。

## 9. 成功标准

- 任一请求都能追溯到 `request_id + tenant + subject + sid + kid + token_context_id + policy_version`。
- 重放同一 challenge 必须失败，且不会因并发验证成功两次。
- 撤销 credential 或 session 后，在约定传播时间内所有受保护入口拒绝访问。
- 网关、SDK 和直接服务调用使用同一签名语义，代理改写请求会被发现。
- 任何生产配置不能将 HTTPS、核心验签、challenge 消费或撤销检查静默关闭。
