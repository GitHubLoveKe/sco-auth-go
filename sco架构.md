> 状态：原始需求来源及当前方案摘要。可执行协议以 [架构评审与设计决策](docs/00-architecture-review.md)、专题文档和 `TODO.md` 为准；本文不替代版本化接口规范。

中文名：SCO 零信任认证架构
英文名：SCO Zero-Trust Auth
仓库项目名：sco-auth 或 sco-gateway
命名解析：
S (Session)：状态维持，负责业务的连贯与滑动过期。
C (Credential)：凭据锚定。原生/服务端可使用 CAM 签发的 mTLS 证书，浏览器默认使用 WebCrypto P-256 应用凭据；可选应用通道另使用独立 CAM certificate。
O (One-time proof)：请求级 OCRA/POTP 动态证明，负责绑定 challenge、请求上下文并防重放。


1. 客户端在安全存储中生成或加载 P-256 应用签名密钥；原生/服务客户端按策略另持 CAM 签发的 mTLS 证书。
2. 登录先完成服务端 challenge、应用签名和 primary identity authentication；新凭据必须经过显式 enrollment，不因验签成功自动建立信任。
3. 每个创建新 session 的 login transaction 在不可缓存的安全响应中逻辑一次下发当前 session 的 POTP seed；服务端以 KMS envelope ciphertext 或引用保存，不使用公开公钥 hash 派生秘密，随后必须完成 seed-confirm。
4. `/api/**`、`/auth/**`、`/iam/**` 等受保护路由使用服务端一次性 challenge，客户端基于 OCRA profile 和 seed 生成长字符串 POTP，并对同一 HTTP 上下文进行 P-256 签名。
5. 静态 `js/css/wasm/png` 等公开资源不带 POTP；是否使用 POTP 由服务端版本化 route policy 决定，客户端不能自行降级。
6. session 默认由同源 Gateway/BFF 使用 `__Host-sco_session; Secure; HttpOnly` cookie 管理；原生/服务 SDK 使用平台安全存储中的 opaque bearer。seed 和私钥不放入 cookie、URL、日志或普通配置；浏览器 non-extractable key 不能完全抵御同源 XSS。
7. session 先校验 token hash 和 session key，再按 session 命名空间读取用户/凭据元数据及加密的 `seed_version -> seed` 映射；生产可把密钥材料拆到独立 KMS/context store。
8. 用户二次认证使用独立的长字符串 `SCO-USER-OCRA/1`，绑定 login 或 step-up challenge、purpose、resource/action，不能复用设备 POTP seed。
9. 身份源通过可插拔 `IdentityProvider` 接入本地账号、LDAP/AD、OIDC 等；SCO 只消费已验证的身份断言并输出认证上下文。
10. CAM 模块负责 mTLS CA/HSM、签发、续期、吊销和 trust/revocation feed；SCO 负责 RA 注册和绑定，v1 application signing credential 与 mTLS credential 分离，网关可终止外部 TLS 后通过内部 mTLS/signed envelope 调用 SCO，SCO 最终验签。
11. 可选 `SCO-BROWSER-AC/1` 在原生 HTTPS/WSS 上建立应用层证书认证和 AEAD 通道；WASM 只封装协议与混淆，WebCrypto 保管不可导出 key，不把该通道称为原生 mTLS，第一版仍叠加请求级签名/POTP。
