# sco-auth-go

SCO Zero-Trust Auth：面向 API、客户端 SDK 和网关的证书签名、POTP 动态令牌与会话认证方案。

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
- [实施 TODO](TODO.md)

根目录的 [原始架构草案](sco架构.md) 保留作为需求来源；与补充设计冲突时，以专题文档和 `TODO.md` 中冻结的决策为准。

## 方案摘要

- **Certificate**：客户端持有证书对应私钥，对登录和 HTTP 请求签名。
- **CAM/RA**：mTLS 模式下 SCO 作为 RA 负责认证和 CSR 校验，独立 CAM 管理 CA/HSM、签发和撤销；客户端私钥不上传。普通 HTTPS/Web 不强制客户端证书。
- **POTP**：seed 首选由服务端 CSPRNG 生成并由 KMS 保护（也可由 KMS/HSM 按证书 thumbprint、随机 salt 和 context 派生），客户端只把 seed 当作不透明秘密，再结合服务端一次性 challenge 生成固定长度动态 token。
- **User OTP**：独立的用户二次认证因子，用于登录和敏感操作 step-up。
- **Session**：只负责会话生命周期、刷新、撤销和策略上下文，不替代证书或 OTP proof。
- **Gateway**：Nginx/APISIX 作为 TLS 和认证执行点，SCO Auth 作为统一认证验证点。
- **Authorization**：SCO 只输出认证上下文，业务资源授权由网关、业务服务或独立授权层负责。
