# sco-auth-go

SCO Zero-Trust Auth：面向 API、客户端 SDK 和网关的 P-256 应用签名、OCRA challenge-response、POTP 动态令牌与会话认证方案。

当前仓库处于**方案设计阶段**，本轮不包含服务或 SDK 实现。

## 文档导航

- [架构评审与设计决策](docs/00-architecture-review.md)
- [总体架构设计](docs/01-system-architecture.md)
- [认证协议与流程](docs/02-protocol-flows.md)
- [安全、密码学与威胁模型](docs/03-security-crypto.md)
- [API、网关契约与状态码](docs/04-api-status-codes.md)
- [SDK、网关与部署运维](docs/05-sdk-gateway-deployment.md)
- [POTP 动态令牌设计](docs/06-potp-dynamic-token-profile.md)
- [传输模式、客户端证书与代理边界](docs/07-transport-certificate-proxy.md)
- [CAM 与网关认证流水线](docs/08-cam-gateway-auth-pipeline.md)
- [框架化评估与实施建议](docs/09-framework-assessment.md)
- [浏览器 WASM 应用层证书通道 Profile](docs/10-browser-wasm-application-channel.md)
- [实施 TODO](TODO.md)

根目录的 [原始架构草案](sco架构.md) 保留作为需求来源；机器可读的版本化参数表/OpenAPI/schema/test vectors 发布后优先级最高，在此之前以 [架构评审与设计决策](docs/00-architecture-review.md) 的本轮基线为准，`TODO.md` 只记录交付状态。

## 方案摘要

- **Application credential**：首版默认 P-256 ECDSA-SHA-256，兼容 WebCrypto；浏览器使用不可导出的应用密钥，不把浏览器 mTLS 当作默认前提。
- **CAM/RA**：CAM 模块独立维护企业 CA/HSM、mTLS 证书签发、续期、吊销和 trust/revocation feed；SCO 作为 RA 做身份绑定和 CSR proof，客户端私钥不上传。
- **POTP**：首版采用 `SCO-POTP-OCRA/1`，以 RFC 6287 OCRA-1/HMAC-SHA-256 为计算内核；服务端 challenge、HTTP 绑定和原子消费由 SCO profile 补充定义。
- **路由策略**：静态 `js/css/wasm/png` 等公开资源不要求 POTP；`/api/**`、`/auth/**`、`/iam/**` 的受保护路由默认要求 session、P-256 请求签名和 POTP，登录引导流程按专门 profile 例外处理。
- **Seed**：每个创建新 session 的 login transaction 响应中逻辑一次下发，客户端写入 WebCrypto/OS 安全存储；seed-confirm、刷新和普通接口不重复下发旧 seed。
- **User-POTP**：独立的长字符串 `SCO-USER-OCRA/1` 因子，用于登录增强、敏感操作和恢复，不复用 POTP seed，也不采用 6/8 位 TOTP。
- **Identity source**：通过 `IdentityProvider` 接口预留本地账号、LDAP/AD、OIDC 等接入；核心只消费已验证的身份断言，不把具体目录实现写死。
- **Session**：浏览器默认由同源 Gateway/BFF 设置 `__Host-sco_session; Secure; HttpOnly` opaque cookie；原生/服务 SDK 使用安全存储中的 opaque bearer。seed 和私钥始终与 session token 分开保存；non-extractable/WebCrypto 不能完全阻断同源 XSS。
- **Gateway**：Nginx/APISIX 负责 TLS/mTLS 终止和 route profile enforcement，SCO Auth 负责统一认证验证；CAM 不进入每请求数据面。
- **Browser application channel**：可选 `SCO-BROWSER-AC/1` 在原生 HTTPS/WSS 上使用独立 CAM application-channel certificate、临时 ECDH 和 AEAD；WASM 封装协议但不冒充原生 mTLS，也不作为秘密存储或 XSS 安全边界。
- **Authorization**：SCO 只输出 authentication context，资源、动作、角色和数据权限由网关、业务服务或独立授权层负责。
