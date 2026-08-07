# SCO 实施 TODO

> 当前阶段：方案设计。以下清单是从设计冻结到首版发布的执行顺序，未勾选项均不代表已经实现。

## 状态说明

- `[ ]` 未开始
- `[-]` 进行中
- `[x]` 已完成并经过验证
- `P0` 阻塞协议或安全性的前置事项
- `P1` MVP 必须项
- `P2` 可在 MVP 后交付

## P0：冻结安全与协议决策

- [ ] **P0** 明确 POTP profile 名称和版本，例如 `SCO-POTP/1`；确认是否以 RFC 6287 OCRA 的 challenge-response 思路为兼容基础。
- [ ] **P0** 冻结 POTP 算法：HMAC-SHA-256、seed 长度、输入字段顺序、二进制编码/域分离规则。
- [ ] **P0** 冻结 POTP 时间策略：time step、允许窗口、时钟偏差；明确时间窗口只负责过期，nonce 原子消费负责防重放。
- [ ] **P0** 冻结 token 字符集、固定长度和最低熵；首选 base64url 32 字符或 base32 26/32 字符，禁止低于 128 bit。
- [ ] **P0** 冻结 seed 生成策略：首选服务端 CSPRNG + KMS envelope encryption；若采用确定性派生，再冻结 KMS/HSM key version、HKDF/HMAC 参数和 `tenant + cert_thumbprint + salt + context_id` 绑定字段。
- [ ] **P0** 明确 seed provision 方式：可信端到端 TLS/mTLS 一次性下发，或 enrollment 阶段预置共享秘密/HPKE 封装；禁止只用公钥 hash + 公开 salt 派生。
- [ ] **P0** 明确 seed 粒度：每个 session、session family、credential generation 或独立 POTP context；首选每个 context 一份。
- [ ] **P0** 冻结服务端 challenge：随机长度、TTL、purpose、请求绑定字段、原子消费和并发失败语义。
- [ ] **P0** 冻结 POTP rotation 状态机：客户端定时/按请求数主动轮换、服务端威胁通知、pending/confirmed/grace/revoked 状态和抖动策略。
- [ ] **P0** 冻结客户端证书模型：CA/issuer、SAN/EKU、证书有效期、mTLS 终止位置、撤销检查和轮换责任。
- [ ] **P0** 冻结 mTLS key 与 HTTP signing key 是否复用；若平台不允许 TLS 私钥做应用签名，定义独立 signing credential 的绑定规则。
- [ ] **P0** 冻结证书应用签名 profile：RFC 9421 covered components、签名算法 allowlist、代理规范化规则和 body digest。
- [ ] **P0** 明确 session 边界：session 只负责会话生命周期；POTP context、证书 credential、用户 OTP 不把秘密放入 session。
- [ ] **P0** 冻结 SCO 认证边界：SCO 输出 authentication context，不维护业务角色、资源权限或数据授权规则。
- [ ] **P0** 冻结 CAM/RA 边界：SCO 验证 CSR/请求码并调用 CAM，CAM/HSM 持有签发私钥；客户端私钥永不上传。
- [ ] **P0** 冻结 CAM API：issue/renew/revoke/status/trust-bundle/revocation feed、service identity、幂等 transaction 和错误语义。
- [ ] **P0** 冻结 Gateway 预检边界：CAM trust bundle、证书链/有效期/EKU/SAN/revocation cache，以及 SCO 最终状态检查的分工。
- [ ] **P0** 冻结用户二次 OTP：首版是否 RFC 6238 TOTP，周期、窗口、失败锁定、恢复码和 step-up token 语义。
- [ ] **P0** 冻结租户、audience、resource、action 和 auth level 命名规则。
- [ ] **P0** 由安全评审确认 threat model、fail-closed、日志禁止字段和数据保留期限。

## P0：设计产物

- [ ] **P0** 将本目录文档中的占位参数整理成一份版本化安全参数表。
- [ ] **P0** 绘制并评审 login、POTP provision、request proof、user step-up、rotation、recovery 的状态机和时序图。
- [ ] **P0** 定义 `Credential`、`ClientCertificate`、`Session`、`DynamicTokenContext`、`UserOtpFactor`、`Challenge` 的 schema 和索引。
- [ ] **P0** 定义 Redis/KV key 命名、TTL、原子操作脚本/事务边界和故障恢复语义。
- [ ] **P0** 定义 KMS key hierarchy、权限、key version、轮换、备份和灾备恢复流程。
- [ ] **P0** 定义 CAM trust bundle/CRL/OCSP feed 的版本、签名、发布、热更新、旧新链 overlap 和最大陈旧时间。
- [ ] **P0** 冻结 CAM 的 CA 签发 key 与 trust/revocation feed 分发签名 key 是否分离，以及各自的 HSM/KMS 权限。
- [ ] **P0** 将状态码表转成可审查的错误注册表，冻结 code 不复用规则。
- [ ] **P0** 为 RFC 9421 和 POTP 生成跨语言签名/令牌 test vectors，包括正例、错例、边界时间和代理改写。

## P1：认证服务 MVP

- [ ] **P1** 搭建无状态 Auth Service 的模块边界：discovery、primary auth、certificate、POTP、session、policy、audit。
- [ ] **P1** 实现配置 schema 和启动校验：issuer、TLS、算法、TTL、KMS、Redis、租户策略。
- [ ] **P1** 实现服务发现接口和能力协商，禁止通过 discovery 降级安全策略。
- [ ] **P1** 实现证书 credential enrollment、proof-of-possession、状态机、查询和撤销。
- [ ] **P1** 实现 CSR/RA/CAM 证书签发适配、证书链验证、短期证书续期和撤销同步。
- [ ] **P1** 实现 CAM issue/renew/revoke/status 调用和 idempotency；CA 私钥只由 CAM/HSM 使用。
- [ ] **P1** 实现登录 challenge、账号密码/外部 IdP 插件和统一错误防枚举策略。
- [ ] **P1** 实现 seed context metadata、一次性 provision 和客户端确认。
- [ ] **P1** 实现随机 seed 生成和 KMS envelope encryption；若启用派生模式，保留 key version/salt 并支持重新计算。
- [ ] **P1** 实现 POTP token 重算、constant-time 比较、context 状态检查和 challenge 原子消费。
- [ ] **P1** 实现 session 创建、opaque token hash、idle/absolute timeout、refresh rotation 和 logout。
- [ ] **P1** 实现 certificate chain、SAN/EKU、有效期、撤销和可信代理转发校验。
- [ ] **P1** 实现 Nginx/APISIX 的 CAM trust bundle 预检、revocation cache、版本化热更新和 fail-closed。
- [ ] **P1** 实现认证决策最小契约：valid、invalid、step-up、auth policy version 和最小 authentication claims。
- [ ] **P1** 实现统一错误 envelope、`request_id`、`WWW-Authenticate`、`Retry-After` 和响应脱敏。
- [ ] **P1** 实现审计事件、敏感字段 redaction、指标和安全告警基础字段。

## P1：用户二次 OTP

- [ ] **P1** 实现独立 `UserOtpFactor` enrollment，不与 POTP context 共用 seed 或 generation。
- [ ] **P1** 实现 TOTP 验证窗口、timestep 原子去重、失败计数、锁定和恢复码单次消费。
- [ ] **P1** 实现动作绑定的一次性 step-up token，并验证 session、subject、resource、action 和 expiry。
- [ ] **P1** 实现用户 OTP 轮换、撤销、恢复和管理员审计。
- [ ] **P1** 明确是否支持长字符串 user-potp；若支持，另建 profile，不修改 POTP 语义。

## P1：网关与 SDK

- [ ] **P1** 实现 Go SDK 的 `KeyStore`、`CertificateProvider`、`DynamicTokenProvider`、`UserOtpProvider`、`SessionStore`、`Transport` 和 `Clock` 抽象。
- [ ] **P1** 实现 Go SDK 的 login、seed provision、challenge、POTP 计算、RFC 9421 签名、refresh 和 logout 高层流程。
- [ ] **P1** 实现 SDK 安全存储适配：内存、文件最小权限、OS store/KMS callback；默认禁止私钥和 seed 导出。
- [ ] **P1** 实现 SDK 的超时、时钟校准、幂等重试和未知提交结果处理。
- [ ] **P1** 实现 SDK 的 seed provision、定时/请求数阈值轮换、服务端 `recommended/required` 通知和网络风险处理。
- [ ] **P1** 生成 OpenAPI、JSON schema、错误 code registry 和 SDK 兼容矩阵。
- [ ] **P1** 实现 Nginx `auth_request` 适配，明确 body digest、内部 mTLS、状态映射和身份头白名单。
- [ ] **P1** 实现 APISIX 外部认证/plugin 适配，SCO 只验证 route audience；resource/action 交给外部授权层，禁止认证结果错误缓存。
- [ ] **P1** 实现代理边界：rewrite 前捕获外部请求并验签，内部使用网关 mTLS/签名 envelope；覆盖 `X-Forwarded-*`、body digest 和 header 注入测试。
- [ ] **P1** 完成一个浏览器/TypeScript SDK 的互操作验证，确认 WebCrypto 和 cookie/CSRF 策略。

## P1：测试与安全验证

- [ ] **P1** 建立证书签名和 POTP 的跨语言向量测试。
- [ ] **P1** 测试同一 challenge/token 的并发消费、重放、过期、context 撤销和多实例竞态。
- [ ] **P1** 测试 method/path/query/body digest、重复 header、代理改写、chunked body 和 Unicode/编码边界。
- [ ] **P1** 测试 session fixation、idle/absolute expiry、refresh reuse、批量注销和撤销传播。
- [ ] **P1** 测试用户 OTP 窗口、重复 timestep、并发、锁定、恢复码和 step-up token 重放。
- [ ] **P1** 测试 mTLS 错误 CA、SAN/EKU、过期/撤销证书、TLS 终止和可信转发。
- [ ] **P1** 注入 Redis、KMS、IdP、认证策略服务、时钟和审计依赖故障，确认认证路径 fail-closed。
- [ ] **P1** 完成依赖扫描、SBOM、密钥泄露扫描、静态分析、模糊测试和日志脱敏检查。

## P2：增强能力

- [ ] **P2** challenge 预取/批量化和低风险路由的受控性能 profile。
- [ ] **P2** OIDC/OAuth 外部身份源、外部授权/PDP 集成和管理员认证策略 API。
- [ ] **P2** 多租户密钥隔离、跨区域 active-active 和撤销传播监控。
- [ ] **P2** WebAuthn/passkey、硬件 attestation 和设备姿态信号。
- [ ] **P2** 受控企业 Web 的浏览器 mTLS/MDM 证书 profile；普通公网 Web 不依赖任意 client certificate 安装。
- [ ] **P2** 短期 workload certificate 自动签发和无缝证书轮换。
- [ ] **P2** 审计不可篡改存储、风险评分、异常设备检测和安全运营报表。

## 发布前验收

- [ ] 所有 P0 决策已形成评审记录，且文档、OpenAPI、test vectors 和 TODO 参数一致。
- [ ] 正常请求必须同时通过 session、证书/应用签名、POTP 和认证策略校验；未授权降级不可用。
- [ ] POTP seed、用户 OTP seed、证书私钥、session/refresh token 和动态 token 不出现在日志、URL 或错误详情中。
- [ ] 任意一个 challenge 在并发环境最多成功一次；重放有稳定业务码和审计事件。
- [ ] credential、POTP context、用户 OTP factor、session 均可独立撤销、轮换和恢复。
- [ ] Redis/KMS/IdP/认证策略服务不可用时，认证路径不会 fail-open。
- [ ] 至少一个 Go SDK、一个浏览器/TypeScript SDK、Nginx 和 APISIX 通过同一协议向量。
- [ ] 完成外部安全评审、渗透测试、运行手册和事件响应演练。

## 待产品确认的问题

- [ ] “POTP”是否作为 SCO 自定义 profile 名称，还是必须兼容某个已有实现/规范。
- [ ] POTP 默认是否每个 API 请求必需，还是按路由策略分级。
- [ ] seed 是否允许在首次登录响应中下发，还是必须独立完成 enrollment 后下发。
- [ ] 客户端证书是由企业 CA 颁发、服务端 enrollment 签发，还是由 SDK 生成并登记。
- [ ] 用户二次 OTP 首版是否只接受 6/8 位 TOTP，还是同时支持长随机字符串。
