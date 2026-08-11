# 传输模式、客户端证书与代理边界

## 1. 设计结论

SCO 把传输层身份、应用层请求证明和会话状态分开处理：

- HTTPS/TLS 保护传输机密性和服务端身份。
- P-256 应用签名证明客户端持有应用私钥，并绑定具体 HTTP 请求。
- `SCO-POTP-OCRA/1` 提供基于服务端 challenge 的共享秘密动态证明。
- mTLS 是 native/service 或受控企业设备的可选连接层增强，不是公网浏览器的默认要求。
- `SCO-BROWSER-AC/1` 是浏览器可选的应用层证书认证加密通道；它不参与原生 TLS 握手，也不改变浏览器 trust store。
- session 只维护生命周期和关联引用，不能单独替代应用签名或 POTP。

## 2. 传输模式

| 模式 | 适用场景 | 首版要求 |
| --- | --- | --- |
| HTTPS + WebCrypto | 公网浏览器、移动端 Web、普通 API | 服务端证书校验 + 独立 P-256 application signing + 按 route policy 的 session/POTP；不要求 client certificate。 |
| HTTPS + mTLS | 企业设备、桌面客户端、服务间调用 | CAM client certificate + 内部/外部 TLS 校验，并按 route policy 继续执行 P-256 签名和 POTP。 |
| HTTPS/WSS + browser application channel | 需要浏览器端到端应用密文的 API | outer HTTPS + 独立 CAM application-channel certificate + ephemeral ECDH/AEAD；第一版仍要求 `request-protected` proof；不等同于 mTLS。 |
| Gateway TLS termination | Nginx/APISIX/Envoy 边缘架构 | 网关完成外部 TLS/mTLS 预检，通过内部 mTLS 和可信 envelope 调用 SCO。 |
| HTTP loopback | 本地协议测试 | 只允许非生产、测试账号和测试 seed；SDK 默认拒绝共享网络上的 HTTP。 |

生产最低使用 TLS 1.2，优先 TLS 1.3；禁止通过普通配置关闭服务端证书校验、降级到非 loopback HTTP 或绕过撤销策略。

## 3. 客户端证书和 CA

### 3.1 CAM 管理的证书模型

CAM 是 mTLS 证书的唯一生命周期管理方：

- 根 CA/intermediate CA 私钥只在 CAM 的 HSM/KMS 或专用签发设施中使用。
- CAM 维护 certificate profile、SAN namespace、`clientAuth` EKU、KeyUsage、有效期、续期、吊销和 revocation feed。
- 客户端 SDK 在本地生成 P-256 私钥和 CSR；SCO 作为 RA 验证用户/设备授权和 proof-of-possession 后调用 CAM。
- CAM 签发的证书只返回证书链和公开元数据，私钥永不上传或由 CAM 返回。
- native/service 客户端可以内置或受控更新 CAM 的**公有 trust bundle**；“客户端带 CA”只表示带有 CA 公钥信任锚，不表示携带 CA 签发私钥。

客户端不能在请求中任意指定受信 CA、SAN、subject 或 role。CAM 必须重新校验 CSR 的自签名、SPKI、profile、SAN namespace、EKU 和 TTL。

### 3.2 浏览器边界

普通浏览器无法可靠、跨平台地由 Web 应用管理 client certificate 和 mTLS 私钥，因此公网 Web v1 不把 mTLS 作为认证前提：

- 浏览器默认使用 WebCrypto non-extractable P-256 application credential；可选 application channel 另使用独立的 non-extractable certificate key 和每通道 ECDH key；同源 XSS 仍可能调用 key 和 HttpOnly cookie，不能把 non-extractable 或 WASM 混淆误写成完整 XSS 防护。
- 服务端登记公钥/JWK thumbprint 和 credential 状态，不把浏览器应用 key 伪装成 X.509 证书。
- application-channel certificate 只在应用层 handshake 中发送，使用独立 EKU/intermediate 和 trust/revocation profile；它不能填充 `mtls_verified` 或 native peer certificate metadata。
- 企业浏览器若由 MDM/系统策略预置 client certificate，可启用独立的 `mtls-request-protected` profile；证书仍由 CAM 签发和轮换。
- 为每个用户使用 hostname/SAN 作为身份映射不能替代 credential registration、撤销和请求签名；per-user hostname 只能是明确 CAM profile 的路由标识，不能作为通用浏览器 mTLS workaround。

### 3.3 浏览器应用层证书通道

`SCO-BROWSER-AC/1` 使用同源 `wss://` 建立内层 channel：服务端先发送独立
application-channel server certificate 和签名的 handshake，浏览器验证后再在
加密消息中发送 client certificate chain 和 transcript PoP。双方使用独立的
ephemeral P-256 ECDH、HKDF-SHA-256 和 AES-256-GCM record key；证书 key 不直接
加密业务数据。

WASM 可以实现固定编码、X.509 profile 解析、transcript/record 状态机，WebCrypto
保管不可导出的长期 key 并执行 sign/ECDH/AEAD。WASM 是可下载、可逆向、可被同源
代码调用的普通代码，不是 secure enclave。详细握手和密钥派生见
[浏览器 WASM 应用层证书通道 Profile](10-browser-wasm-application-channel.md)。

该通道的第一版只作为 `browser-channel-request-protected` 的附加层：inner request
仍按 `request-protected` 验证 RFC 9421、OCRA/POTP 和 challenge。channel 终止端可以
是 SCO；Gateway 若不可信，只能通过内部 mTLS/signed envelope 转发 opaque frame，
不能把 channel certificate 当作 native TLS 预检结果。

## 4. 应用签名 key 与 mTLS key

v1 把应用签名 credential 和 mTLS credential 视为两个独立对象：

- 普通浏览器默认只有应用签名 key，不持有 native mTLS key。
- 启用 `SCO-BROWSER-AC/1` 时，浏览器另持 application-channel certificate key；每个 channel 再生成 ephemeral ECDH key。三者均不能复用。
- native/service 另生成 P-256 signing key；SCO/CAM 建立 `signing_credential -> mtls_credential -> subject/device` 的明确绑定。
- 同一 SPKI 复用留作后续 profile，不能在 v1 根据平台“看起来支持”自动启用。
- 任何情况下都不能由调用方临时组合“证书 A + 未登记签名 key B”。

证书、应用 key 和 POTP context 可以协调轮换，但不默认共享 generation 或撤销状态；一个材料被撤销时，策略决定是否级联撤销关联 session/context。

## 5. TLS 终止和可信转发

### 5.1 直接连接

```text
Client SDK/Browser -- HTTPS --> SCO Auth or Gateway --> API
```

客户端验证服务端 issuer。v1 允许受控 Gateway 作为 seed 信任边界，要求 `no-store`、无日志和内部 mTLS；若 Gateway 不可信，seed 响应必须 TLS passthrough 到 SCO。HPKE/独立加密 key 作为后续 profile，不在 v1 假定可用。

### 5.2 网关终止

```text
Client -- HTTPS/mTLS --> Nginx/APISIX -- internal mTLS --> SCO Auth
                                      |
                                      +--> Downstream API
```

网关在 rewrite 前捕获：

- 实际 method、authority、normalized path/query。
- RFC 9530 `Content-Digest`：去除 transfer framing 后、Content-Encoding 解码前的 message content bytes；同时捕获 `content-type`/`content-encoding`。
- TLS/mTLS peer metadata、trust bundle version 和 revocation version。
- 客户端完整 RFC 9421 signature input/headers；v1 由 SCO 最终验签，Gateway 不只传布尔验签结果。

网关必须删除客户端提交的同名 `X-Forwarded-*`、`X-Client-Cert*`、`SSL-Client-*` 和 `X-SCO-*` 字段，再通过内部 mTLS 和 signed envelope 传递上下文。SCO 不接受普通客户端 header 作为证书或身份真相。

内部 envelope 至少绑定：

```text
gateway_id
authentication_profile
auth_policy_version
tenant_id
audience
original method/authority/path/query
content_digest
content_type/content_encoding
client_signature_fields
client certificate thumbprint/serial (if mTLS)
trust_bundle_version
revocation_version
original_request_hash
issued_at/expires_at
gateway_signature
```

`original_request_hash` 只能证明网关捕获的请求版本，不能替代 SCO 所需的 canonical HTTP components；完整客户端 signature fields 必须透明传递并由 SCO 最终验证。Gateway 必须使用内部 mTLS + signed envelope，不能让客户端自报的 header 选择 route profile、session、credential 或 context。

### 5.3 Gateway 转发应用层密文

```text
Browser -- outer HTTPS/WSS --> Gateway -- internal mTLS --> SCO channel terminator
          <======== SCO-BROWSER-AC/1 opaque records ========>
```

该模式不是 TLS passthrough：outer TLS 可以在 Gateway 终止，但 inner record 仍由
SCO/专用 terminator 解密。Gateway 只捕获 outer origin/authority/endpoint、
WebSocket connection/frame hash、route policy 和时序，不能继续声明已经验证 inner
method/path/body 或 application certificate。terminator 解密后必须重新构造 inner
RFC 9421 components 和 RFC 9530 digest，并与可信 outer route/audience/policy 绑定。

Gateway 提交的 `application_channel` context 与 native `tls` context 必须是不同
字段；客户端伪造的 channel ID、certificate thumbprint 或“已解密”header 一律删除。
如果 Gateway 同时负责服务 HTML/JS/WASM/trust bundle，则它仍属于前端代码分发
信任边界；application channel 不能在代码本身被替换时继续声称防御该 Gateway。

## 6. CAM、SCO、Gateway 的责任矩阵

| 生命周期动作 | CAM | SCO/RA | SDK/客户端 | Gateway |
| --- | --- | --- | --- | --- |
| 生成私钥 | 不参与 | 校验 key policy | 本地安全生成 | 不参与 |
| CSR/身份授权 | 校验证书技术 profile | 验证用户/设备和 PoP，决定是否允许申请 | 提交 CSR | 只转发可信内部调用 |
| 证书签发 | HSM 签发并审计 | 调用、校验响应并激活 credential | 安全保存证书链 | 更新 trust bundle |
| 证书续期 | 签发新证书 | 绑定新旧 credential、更新 session policy | 提前发起、切换 key | 受控 overlap |
| 吊销 | 更新 CA/revocation feed | 立即撤销本地 credential/session 关联 | 删除/停用本地 key | 刷新撤销缓存并拒绝不受信连接 |
| 每请求 mTLS | 不进入数据面 | 最终检查 credential 状态 | 提供 client cert | TLS 终止和预检 |
| application-channel 握手 | 签发/撤销专用 client/server certificate | 验证 session、credential、transcript、record 和 inner request | WebCrypto key + WASM protocol state | outer TLS/Origin/opaque frame 转发或受控 terminator |
| 每请求应用认证 | 不参与 | 验证签名、POTP、session | 生成 proof | 捕获原始请求并调用 SCO |

CAM 不需要、也不应被同步调用验证每一个 API 请求。Gateway 和 SCO 使用版本化、签名的 trust/revocation feed，并定义最大陈旧时间；超过上限时受保护路由 fail-closed。

## 7. 证书轮换和撤销

1. SDK 在 `not_after` 前按策略随机抖动发起 rotation intent。
2. SCO 验证当前 credential、subject、tenant 和必要的 user-POTP/step-up。
3. SDK 生成新 P-256 key/CSR，SCO 调 CAM issue/renew。
4. SCO 校验 CAM 返回证书的 SPKI、SAN、EKU、issuer 和 TTL，客户端完成新 key proof。
5. 新 credential/context active 后，旧证书只保留明确的短 overlap；高风险路由可立即要求新证书。
6. 丢失或疑似泄露时，SCO 先阻断本地 credential/session/context，后台保证 CAM 吊销和 feed 发布；不能因 CAM 暂时不可用而继续接受明确已撤销的 credential。

## 8. 代理测试和故障策略

必须测试 path rewrite、query 重排、重复 header、绝对 URI、chunked body、压缩/解压、Unicode 编码、TLS 终止、错误 CA、SAN/EKU、过期证书、revocation cache 过期和伪造身份头。

| 故障 | 行为 |
| --- | --- |
| CAM issue/renew 不可用 | 新签发/续期失败；已有证书按 revocation freshness policy 处理。 |
| CAM revoke 不可用 | SCO 立即本地阻断；后台重试 CAM 并告警，不能恢复已阻断 credential。 |
| trust bundle 过期 | mTLS route fail-closed，不降级为 session/POTP。 |
| application-channel trust/revocation 过期 | `browser-channel-request-protected` fail-closed，不降级为普通 WebSocket、session-only 或伪 mTLS。 |
| channel AEAD/transcript/sequence 无效 | 关闭 channel、拒绝 frame 并记录风险事件；不尝试明文解析或原样重放。 |
| gateway envelope 无效 | SCO 拒绝请求并记录不可信代理事件。 |
| body digest 无法可信获得 | 禁止 body-sensitive profile，或拒绝该路由。 |
| 内部 mTLS/认证服务不可用 | 受保护请求返回 503/504，不能静默放行。 |
