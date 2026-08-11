# 浏览器 WASM 应用层证书通道 Profile

## 1. 文档定位

本文定义一个可选的浏览器应用层安全通道候选 profile：`SCO-BROWSER-AC/1`。
它使用浏览器原生 HTTPS 作为外层传输，在 `wss://` 二进制帧中建立一个由
应用证书认证、由临时密钥协商并由 AEAD 保护的内层通道。

本文的“类 mTLS”只描述**应用层双向证书证明**，不表示浏览器真的在原生
TLS ClientHello 中提供了 X.509 client certificate。普通 Web 页面仍然不能
修改浏览器 CA 库、接管 `fetch` 的 TLS 校验或打开任意 TCP socket。

仓库当前没有服务或 SDK 实现；本文是待安全评审和向量冻结的设计 profile，
不是已交付能力。

## 2. 决策摘要

- 外层必须是浏览器正常校验的 HTTPS/TLS 1.2+，优先 TLS 1.3；生产禁止降级到 HTTP。
- v1 通道使用同源 `wss://`，只承载可靠、有序的 WebSocket binary frame；WebTransport 留作后续适配器。
- 浏览器使用独立的 CAM application-channel certificate，不复用 WebCrypto application-signing key，也不复用 native/service mTLS key。
- 证书密钥只用于握手签名；每个通道另生成临时 P-256 ECDH key，不能把 ECDSA key 当作 ECDH key。
- `SCO-BROWSER-AC/1` 使用 P-256 ECDH、HKDF-SHA-256 和 AES-256-GCM；具体字节编码和 test vectors 冻结后才可实现。
- WASM 是协议封装、DER/X.509 解析和混淆载体，不是安全隔离、可信执行环境或秘密存储。
- 长期私钥、POTP seed 和 session cookie 不进入 WASM linear memory；密钥操作优先由 WebCrypto 对不可导出的 `CryptoKey` 执行。
- 首个数据面 profile `browser-channel-request-protected` 在现有 `request-protected` 之上增加通道认证和内层加密；它不替代 P-256 HTTP signature、OCRA/POTP、session 或 Gateway attestation。
- 该 profile 不能满足或设置 `mtls-request-protected`、`mtls_verified` 或 native TLS peer certificate 字段。
- 如果未来要让“通道握手一次认证”替代每请求 proof，必须另立 profile、威胁模型和安全评审，不能通过配置开关隐式替换。

## 3. 能力与非目标

### 3.1 能力

在**静态代码分发仍可信、应用证书私钥未泄露、通道终止端可信**的前提下，
该 profile 可以：

1. 让服务端验证浏览器持有 CAM 签发的 application-channel certificate 私钥。
2. 让浏览器验证服务端持有独立的 application-channel server certificate 私钥。
3. 使用临时 ECDH 为每个通道提供前向保密和独立的双向 AEAD keys。
4. 让仅能看到外层 HTTPS 的 Gateway 转发不可解读、不可篡改的内层请求帧。
5. 将内层请求、session、audience、证书 thumbprint 和现有 request proof 绑定在一起。

### 3.2 非目标

- 不把 WASM 混淆当作防止逆向、XSS、浏览器扩展或终端失陷的安全边界。
- 不改变浏览器原生 HTTPS 的服务端证书验证或系统 trust store。
- 不让网页安装、选择或发送原生 mTLS client certificate。
- 不隐藏外层 host、WebSocket endpoint、连接时序、大小、IP、cookie 或流量模式。
- 不保证不可信 Gateway 能阻止丢包、阻断、延迟、连接重置或流量分析。
- 不让客户端证书 SAN、subject、thumbprint 或成功建链结果直接成为业务角色/权限。
- 不让客户端的证书校验结果成为服务端信任依据；服务端必须独立验证证书和撤销状态。
- 首个 `channel-bootstrap` 需要 active session 和已经签发的 application-channel certificate，因此不保护首次 enrollment/login 或同一 login response 中的 seed provision。该阶段仍使用受信 Gateway、TLS passthrough 或以后单独评审的 pre-session HPKE/bootstrap profile，不能形成“先有 channel 才能取得 channel credential”的循环。

## 4. 术语和密钥域

| 材料 | 用途 | 持有方 | 是否进入 WASM |
| --- | --- | --- | --- |
| `application_signing_key` | 现有 RFC 9421 HTTP signature | 浏览器 WebCrypto + SCO 公钥记录 | 否，WASM 只接收待签名 bytes 和结果 |
| `application_channel_key` | 申请并使用 application-channel certificate 的 ECDSA 私钥 | 浏览器 WebCrypto + CAM 证书记录 | 否，保持为 `CryptoKey` |
| `channel_ephemeral_key` | 每次握手的 P-256 ECDH 临时密钥 | 浏览器/服务端内存 | 私钥不进入 WASM；公钥可进入 |
| `native_mtls_key` | 原生 TLS ClientHello 的 client certificate | native/service 或受管浏览器 | 不属于本 profile |
| `server_channel_key` | application-channel server certificate 的签名私钥 | 服务端 HSM/KMS | 不进入浏览器 |
| `POTP seed` | 现有请求级 OCRA proof | 浏览器安全存储 + SCO/KMS | 不进入 WASM |
| `outer TLS key` | 浏览器和外层 HTTPS peer 的连接保护 | 浏览器 TLS 栈 | 浏览器不可访问 |

`application_channel_key`、`application_signing_key` 和 `native_mtls_key` 必须有
不同的 credential ID、用途、轮换和撤销状态。证书不是私钥证明；只有在同一新鲜
握手 transcript 上完成签名 proof-of-possession 后，证书才可绑定到通道身份。

## 5. 通道拓扑

### 5.1 直接终止

```text
Browser JS + WASM + WebCrypto
        | wss:// (browser-managed outer TLS)
        v
SCO channel terminator
        | internal mTLS + trusted envelope
        v
Downstream API / authorization layer
```

### 5.2 Gateway 只转发密文

```text
Browser
  | outer HTTPS/TLS + WebSocket frames
  v
Edge Gateway
  | route/Origin/size checks; no inner decryption
  | internal mTLS + signed frame attestation
  v
SCO channel terminator
  | decrypt + certificate/record/request verification
  v
Downstream API / external PDP
```

Gateway 终止外层 TLS 不等于 TLS passthrough。这个 profile 的内层密文由
channel terminator 处理；Gateway 若需要读取内层 path、body、DLP 或业务授权
字段，必须明确成为 channel terminator 的信任边界，不能一边声称看不到明文，
一边继续依赖现有明文 body inspection。

## 6. Certificate Profile

### 6.1 客户端证书

候选 profile 名称：`browser-application-channel-v1`。

- `CA=false`，只允许 leaf certificate。
- 公钥：P-256 ECDSA；KeyUsage 至少为 `digitalSignature`。
- EKU：使用独立的企业 OID，例如待分配的 `id-kp-scoApplicationChannel`；不直接复用 `clientAuth`。
- SAN：使用受控 URI namespace，例如 `sco://<tenant>/subjects/<subject>/devices/<device>`。
- SAN 只用于稳定绑定和审计，不放业务 role、resource 或 action。
- 有效期短于普通设备证书，并受 tenant policy 上限约束；建议每次 rotation 生成新 key。
- 证书签发使用独立 application-channel intermediate；不能与 native mTLS intermediate 混用。
- CAM 返回证书链和公开 metadata，客户端私钥永不上传或由 CAM 生成。

### 6.2 服务端证书

候选 profile 名称：`server-application-channel-v1`。

- 使用独立 server application-channel intermediate 和 server-specific EKU。
- 服务端私钥保存在 HSM/KMS 或等价的不可导出密钥设施。
- 证书 identity 必须绑定服务 audience/endpoint；不能仅凭 outer host 推断内层服务身份。
- server certificate 不替代浏览器对 outer HTTPS 公网证书的校验。

### 6.3 信任 bundle

客户端只接受部署级配置的 application-channel trust bundle：

- bundle 只包含 CA 公有证书和版本化 metadata，不包含任何 CA 私钥。
- bundle metadata 由独立的分发签名 key 签名；分发签名 key 不与 CA 签发 key 混用。
- bundle 轮换只允许明确的旧新 overlap、最小版本和截止时间。
- 只有经独立认证分发的打包应用/扩展/WASM 才能把内置 bundle 作为独立初始锚；普通同源网页中的 bundle 只继承该 Web origin 的代码分发信任。动态更新必须由已信任的 bundle-signing key 验证，不能把同一响应里的任意 CA 当作信任锚。
- 浏览器端验证不是服务端安全依据；服务端仍使用自己的 trust/revocation feed 独立验证客户端证书。

如果攻击者能够替换包含 HTML、JS、WASM 和 bundle 的同源代码，攻击者也能替换
校验逻辑或 trust anchor。要把 Gateway 视为不可信且仍信任浏览器代码，需要独立
认证 origin、签名打包应用/扩展、企业策略或其他独立代码分发信任；SRI 和 WASM
混淆本身不能解决这个问题。

### 6.4 证书路径验证基线

client 和 server 必须各自执行受约束的 RFC 5280 path validation；对端随握手发送
的 intermediate 只是候选链，不能成为 trust anchor。候选 profile 固定：

- trust anchor 只能来自部署级初始 bundle 或由已有 bundle-signing key 验证的更新。
- intermediate 必须 `BasicConstraints CA=true`、满足 `pathLenConstraint`、包含 `keyCertSign`，并符合受控 NameConstraints/issuer allowlist。
- leaf 必须 `BasicConstraints CA=false`、P-256、ECDSA-SHA-256、`digitalSignature` 和对应的专用 application-channel EKU；不接受 `anyExtendedKeyUsage` 替代。
- 未识别的 critical extension、SHA-1/MD5、未知算法参数、超出最大 chain depth、非法时间或不满足 name constraints 的链全部拒绝。
- server leaf 必须精确匹配配置的 channel audience 和 endpoint SAN；不使用 Common Name fallback，也不把 outer TLS hostname 自动视为 inner identity。
- client leaf 的 tenant/subject/device SAN 必须与服务端 session 和 `ApplicationChannelCredential` 记录一致，不能由证书字段直接派生业务权限。
- 客户端在接受 ServerHello 前检查签名的 server revocation feed/version/freshness；服务端在接受 ClientAuth 前检查 client revocation feed 和 SCO 本地 revoked authority。任一 feed 超过 policy 最大陈旧时间即 fail-closed。

实现前必须冻结允许的 certificate signature algorithm、chain depth、clock skew、
critical extensions、server SAN URI/DNS 规则和 revocation feed bytes，并生成 path
building/validation 的正负向量；不能只调用库默认“verify certificate”。

## 7. Enrollment、激活和轮换

浏览器 application-channel credential 不走原生 TLS mTLS enrollment，且不能
在没有 primary identity 的情况下自签自信。建议流程如下：

1. 浏览器先完成 application-signing `initial-enrollment`、`login-bootstrap`、active session 和必要的 seed-confirm；application-channel credential enrollment 是登录后的独立强认证 transaction。
2. 浏览器在 WebCrypto 创建不可导出的 P-256 `application_channel_key`，并在提交 CSR 前通过 structured clone 保存为带 enrollment/rotation transaction 和本地 generation 的 pending IndexedDB 记录；只有持久化成功才继续。
3. WASM 只负责按固定 DER 规则组装 PKCS#10 `CertificationRequestInfo`；WebCrypto 使用 ECDSA/SHA-256 签名并返回固定 64-byte P1363 `r || s`，CSR 适配器必须转换为 DER `ECDSA-Sig-Value`，并固定 `ecdsa-with-SHA256` AlgorithmIdentifier。首次提交前，SDK 把 exact CSR DER、CSR/SPKI thumbprints 和 issue idempotency key 原子写入 pending 记录；ECDSA 重签不保证相同 bytes，reload 后必须复用已保存 CSR。私钥不离开 WebCrypto。
4. SCO 验证 enrollment transaction、CSR 自签名、public key PoP、subject/device policy，并以 RA 身份调用 CAM 的新 certificate profile。
5. SCO 校验 CAM 返回证书的 SPKI、SAN、EKU、issuer、有效期和 trust/revocation version，创建 pending `ApplicationChannelCredential`。客户端先把返回的 exact certificate chain、activation transaction/challenge 和 activation idempotency key 原子写入本地 pending 记录，再发送 activation；崩溃后幂等重试必须使用同一材料。
6. 浏览器按下述固定 activation transcript 签署 proof；SCO 通过原子 activation transaction 将 credential 标为 active，并让 committed retry 返回同一 certificate/result。
7. 客户端收到 committed 结果后才把本地 pending credential 原子更新为 active。页面 reload 后必须按 transaction + CSR/SPKI thumbprint 找回原 pending `CryptoKey`、CSR、certificate 和 idempotency data，不能生成新 key 后套用旧 certificate。WebCrypto 没有独立“密钥存储 API”，脚本也拿不到浏览器内部 key handle；SDK 只持有 `CryptoKey` 对象引用，不导出 raw private key 给业务代码或 WASM。
8. rotation 在 `not_after` 前按抖动策略发起，新的证书和 key 完成 PoP/activation 后才切换；旧 credential 只保留有限 overlap。
9. revoke 先在 SCO 本地阻断 credential、关联 channel 和 session，再异步发布 CAM revocation；已撤销 credential 不能因 CAM 暂时不可用而恢复。

activation proof 的签名输入使用第 10.2 节同一 length-prefixed encoder：

```text
activation_message = encode(
  "SCO-BROWSER-AC/1 certificate activation",
  tenant_id, subject_id, application_channel_credential_id,
  enrollment_or_rotation_transaction_id,
  activation_challenge_id, activation_challenge_value,
  certificate_profile, certificate_thumbprint, spki_thumbprint,
  activation_session_binding_id, auth_policy_version, issued_at, expires_at
)
```

`activation_session_binding_id` 由 credential activation transaction 在已有 active
session 下单独生成和保存，不是第 9.2 节每次 channel challenge 使用的
`session_binding_id`，两者不能互换或由客户端选择。

浏览器使用 application-channel certificate key 对 `activation_message` 执行
ECDSA-SHA-256，wire signature 固定为 64-byte P1363。issue/renew 的 idempotency
绑定已认证调用方、tenant、operation、profile、transaction、idempotency key 和
CSR thumbprint；revoke 则绑定调用方、profile、serial/thumbprint、reason 和
idempotency key，不要求不存在的 CSR。证书轮换不能复用 `application_signing_key`
的 SPKI，也不能把 application-channel certificate 误登记为 native `ClientCertificate`。

服务端必须在一个事务/等价原子提交中完成 activation challenge/transaction consume、
credential `pending -> active` 和 durable idempotency result；不能先消费 challenge 再
异步激活。若存储不支持单事务，使用可恢复的 `reserved -> committed` 状态机，重试
同一 idempotency key 必须完成或返回同一 committed 结果，不能永久卡在 pending。

## 8. WASM 与 WebCrypto 边界

### 8.1 推荐职责

```text
TypeScript glue
  -> WebSocket / Origin / storage / WebCrypto API
  -> WASM protocol core
       -> fixed encoding / transcript hash input / X.509 profile checks
       -> record framing / state machine / size and version checks
```

WASM 可以封装以下容易被业务代码错误拼接的逻辑：

- 固定字段顺序和长度编码。
- CSR/证书 profile 的 DER 解析和约束检查。
- handshake transcript 和 record AAD 的构造。
- channel state、sequence、re-handshake 和错误状态机。
- AES-GCM、ECDH、HKDF 的调用参数校验；实际密钥操作优先委托 WebCrypto。

### 8.2 禁止边界

- 不把私钥、POTP seed、session token、CA private key 或长期对称密钥写入 WASM 常量。
- 不把不可导出的 `CryptoKey` 导出为 raw bytes 后再交给 WASM。
- 不把“WASM 代码不易读”写成机密性、反 XSS 或反调试保证。
- 不允许 WASM 自己决定 issuer、trust bundle、算法、endpoint、audience 或 route policy。
- 不允许 JS 业务调用任意低层 `sign`, `decrypt`, `export` 接口绕过 profile 状态机。

部分浏览器 WebCrypto 实现需要先以 `deriveBits` 得到短暂的 ECDH shared-secret
`ArrayBuffer`，再导入 HKDF。SDK glue 必须限制该 buffer 的作用域，不持久化、不日志、
不传入 WASM，并在导入 non-extractable 派生 key 后 best-effort 清零；JavaScript
运行时不保证可靠 secure erase，因此 threat model 仍不覆盖完全失陷的同源环境。

### 8.3 发布和供应链

- WASM 使用 `application/wasm`、内容寻址文件名、不可变缓存和受控 CSP；具体 CSP 需按目标浏览器验证。
- 构建开启 reproducible build、符号裁剪、依赖锁定、SBOM、签名发布和回滚保护。
- HTML/JS/WASM 的版本、协议 profile、trust bundle version 和 test-vector version 必须一致。
- 可使用压缩、名称裁剪和控制流整理提高逆向成本，但不把这些措施计入认证强度。
- 在 dedicated worker 中运行可以减少业务误用，但 worker 与同源脚本不是密码学隔离边界。

部署必须在以下两种信任模式中明确选择：

1. **Trusted Web Origin**：提供 HTML/JS/WASM 的 origin/Gateway 属于信任边界。内容寻址、签名 release manifest 和 SRI 用于供应链/缓存一致性，但不声称抵抗该 origin 主动替换代码。
2. **Independent Bootstrap**：要防御 outer Gateway 替换前端代码，必须由签名打包应用、浏览器扩展、企业策略或独立 TLS-passthrough origin 提供固定 manifest verification key。可信 wrapper 在编译 WASM 前验证 artifact signature/hash，并持久化单调递增的 minimum artifact/bundle version，拒绝 rollback。

普通网页若 HTML/JS 和 verifier 都由同一个不可信 Gateway 提供，就不能实现第二种
模式；mutable HTML 可以同时替换 hash、manifest key 和校验器。部署文档必须写明
选择的模式，不能只写“WASM 已签名”而不说明谁持有不可替换的验证锚。

## 9. 外层连接和反 CSRF

### 9.1 外层要求

v1 只支持同源或显式受信 origin 的：

```text
wss://<configured-authority>/v1/auth/channels
```

浏览器负责 outer TLS；WASM 不读取 TLS certificate、TLS exporter 或底层 socket。
WebSocket 握手必须：

- 校验 `Origin` allowlist；不能只依赖 cookie 的 SameSite 行为。
- 使用固定的 `Sec-WebSocket-Protocol: sco-ac-v1`。
- 每个协议 message/record 映射为一个浏览器完成 fragmentation reassembly 后的 WebSocket binary message；拒绝 text message、尾随 bytes、一个 message 内拼接多个 record 或跨 message 共享 record。
- 限制最大 frame、握手时间、并发 channel 和来源 IP/tenant/session 速率。
- 只允许服务端根据 route policy 选择 audience、endpoint 和 profile。
- 不接受客户端通过 URL、header 或 JSON 自报 subject、role、tenant 或 certificate status。

### 9.2 Channel challenge

建立通道前，浏览器通过普通 HTTPS `POST /v1/auth/challenges` 请求
`purpose=channel-establish`。该请求使用 `channel-bootstrap`，需要现有 session、
CSRF token 和 Origin 校验。服务端记录独立 schema：

```text
challenge_id / value_hash
purpose = channel-establish
session_key / session_binding_id
tenant_id / audience
application_channel_credential_id
outer_origin / outer_authority / channel_endpoint
channel_profile / target_authentication_profile / auth_policy_version
max_channel_lifetime
issued_at / expires_at
channel_challenge_context_hash
status = issued | consumed | expired | revoked
```

`session_binding_id` 是服务端为本次 channel challenge 生成的短期随机 opaque value，
不是 `sid`、cookie/token 或客户端可选 KV key；challenge response 可以返回它，服务端
记录把它映射到真实 session key。

服务端按第 10.2 节 encoder 计算：

```text
channel_challenge_context_hash = SHA-256(encode(
  "SCO-BROWSER-AC/1 channel challenge",
  tenant_id, session_binding_id, audience,
  application_channel_credential_id,
  outer_origin, outer_authority, channel_endpoint,
  channel_profile, target_authentication_profile,
  auth_policy_version, max_channel_lifetime,
  issued_at, expires_at
))
```

hash 输入中的 `max_channel_lifetime` 使用 uint32 seconds，`issued_at/expires_at`
使用 uint64 Unix seconds；API 的 RFC 3339 表示必须无歧义转换到这些值。

challenge response 返回 context hash 的全部公开输入，客户端必须重算并检查。
签发时不声称绑定尚未生成的 transcript。WebSocket 第一条 `ClientHello` 回显
challenge ID/value、context hash、target authentication profile 和 issued/expires，后续 transcript 覆盖它们；
服务端重新计算 hash 并与不可变 challenge 记录比较。服务端在双方 PoP、
Finished 和 ClientFinished 全部通过后，以 challenge/session/credential 做一次 CAS，
在同一原子边界创建 active channel state；只有 CAS 获胜者收到加密
`ChannelEstablished` acknowledgment，失败者按 replay 关闭。

这样可以避免跨站页面仅凭浏览器自动携带的 HttpOnly cookie 建立通道，也避免把
一个 channel ticket 无限复用。challenge value 即使被外层 Gateway 看见，也不能
替代 application-channel private key 的 transcript proof。

## 10. Handshake Profile

### 10.1 固定候选参数

| 项目 | `SCO-BROWSER-AC/1` 候选值 |
| --- | --- |
| framing | 固定顺序 length-prefixed binary fields，unsigned big-endian |
| outer transport | ordered/reliable WebSocket binary frames |
| certificate proof | ECDSA P-256 + SHA-256 |
| ephemeral key exchange | P-256 ECDH，每次 channel 新生成 |
| KDF | HKDF-SHA-256，显式 domain separation |
| record AEAD | AES-256-GCM |
| nonce | 每方向独立 IV + 单调 sequence，禁止 nonce reuse |
| certificate validation | dedicated CA bundle、SAN、EKU、KeyUsage、有效期、revocation policy |
| forward secrecy | 必须使用 ephemeral ECDH，不使用静态证书 key 加密业务数据 |

client/server nonce 均为 32-byte CSPRNG；ephemeral key 每次握手重新生成、只使用一次，
失败或关闭后删除。双方严格解析 named-curve P-256 SPKI、验证公钥点和算法参数，
拒绝 infinity、错误曲线、尾随 bytes 或非规范编码。

以上是候选参数；在版本化安全参数表、跨语言 vectors 和浏览器兼容性验证完成
前，不得把任意库的默认行为视为协议定义。

### 10.2 Transcript 编码

所有 handshake message 使用固定编码：

```text
field   = uint32_be(byte_length) || byte_value
message = uint16_be(message_type) || uint16_be(field_count) || field...
```

每种 message 的字段数量、顺序和最大长度由 profile 固定；整数值使用规定宽度的
unsigned big-endian bytes，再作为 field value。字符串统一 UTF-8，profile、算法、
version 和 ID 字段限制为 ASCII。公钥使用 DER SubjectPublicKeyInfo，certificate
chain 使用按 leaf-to-root-candidate 顺序的 DER certificate fields。禁止 JSON、
语言默认序列化、可忽略未知字段或未加长度前缀的 `a || b` 作为签名输入。

固定 message schema 为：

```text
ClientHello = encode(
  protocol_version, channel_profile, fixed_cipher_suite,
  outer_origin, outer_authority, channel_endpoint,
  audience, authentication_profile, auth_policy_version,
  channel_challenge_id, channel_challenge_value,
  channel_challenge_context_hash,
  channel_challenge_issued_at, channel_challenge_expires_at,
  requested_channel_lifetime,
  client_nonce, client_ephemeral_spki
)

ServerHelloUnsigned = encode(
  protocol_version, channel_profile, selected_cipher_suite,
  outer_origin, outer_authority, channel_endpoint,
  audience, authentication_profile, auth_policy_version,
  policy_digest, channel_id, channel_binding_id,
  accepted_channel_lifetime,
  server_nonce, server_ephemeral_spki,
  server_certificate_chain,
  server_certificate_profile,
  server_trust_bundle_version,
  server_revocation_version, server_revocation_fresh_until
)

T0 = SHA-256(encode("SCO-BROWSER-AC/1 transcript 0",
                   ClientHello, ServerHelloUnsigned))
server_proof_message = encode("SCO-BROWSER-AC/1 server proof", T0)
server_signature = ECDSA-SHA256(server_channel_key, server_proof_message)

ClientAuthUnsigned = encode(
  channel_id, channel_binding_id,
  application_channel_credential_id,
  client_certificate_chain, client_certificate_profile,
  client_certificate_thumbprint, client_spki_thumbprint,
  client_trust_bundle_version, client_revocation_version,
  auth_policy_version
)

T1 = SHA-256(encode("SCO-BROWSER-AC/1 transcript 1",
                   ClientHello, ServerHelloUnsigned,
                   server_signature, ClientAuthUnsigned))
client_proof_message = encode("SCO-BROWSER-AC/1 client proof", T1)
client_signature = ECDSA-SHA256(application_channel_key,
                               client_proof_message)
T2 = SHA-256(encode("SCO-BROWSER-AC/1 transcript 2",
                   T1, client_signature))
```

`fixed_cipher_suite` 必须精确等于 profile 固定值，v1 不做算法回退协商。
ClientHello 的 origin/authority/endpoint、audience、channel/target authentication
profiles、policy、challenge/context hash 和 issued/expires 必须与 challenge response
逐字节一致；`requested_channel_lifetime` 不得超过 challenge 的 maximum。
ServerHello 中所有策略、证书链、trust/revocation version 和 lifetime 都进入
`T0`；ClientAuth 的证书链、credential 和 session binding 都进入 `T1`，不存在
可在签名外修改的安全字段。

ECDSA-SHA256 的输入是上面完整的 `*_proof_message` bytes，算法内部对它执行一次
SHA-256。WebCrypto 直接把这些 bytes 传给 `subtle.sign`；Go/HSM 必须对相同 bytes
执行一次 SHA-256 后签名，不能把已经是摘要的 `T0/T1` 直接交给会再次或不再 hash
的未声明 API。握手 wire signature 固定为 64-byte P1363 `r || s`。

`outer_origin`、`outer_authority`、`channel_endpoint` 来自部署配置和实际连接；
客户端不能将任意值升级为信任。`channel_binding_id` 和 32-byte `channel_id` 由
服务端 CSPRNG 生成，并在服务端绑定 session、tenant、audience、certificate policy
和 revocation snapshot；对外文本表示使用 base64url，无 padding。

### 10.3 握手顺序

```text
Client                                  Server
  |-- WebSocket upgrade + Origin ------->|
  |<-- protocol selected ----------------|
  |-- ClientHello ---------------------->|  no client certificate yet
  |<-- ServerHello + server cert --------|
  |<-- server signature over T0 ----------|
  |                                      |
  |-- derive ephemeral shared secret -----|
  |-- encrypted ClientAuth -------------->|  client cert chain + PoP
  |<-- encrypted ServerFinished ----------|
  |-- encrypted ClientFinished ---------->|
  |                    atomic challenge CAS + channel create
  |<-- encrypted ChannelEstablished ------|
  |                                      |
  |<========== encrypted records ========>|
```

具体验证顺序：

1. ClientHello 严格按 10.2 编码，包含固定 suite、channel challenge、client nonce 和 client ephemeral SPKI；不先明文发送 client certificate，减少稳定设备证书泄露。
2. ServerHello 返回完整 `ServerHelloUnsigned + server_signature`。客户端先按第 6.4 节验证 server chain、SAN/EKU/KeyUsage、签名算法、有效期、server revocation freshness 和 `server_signature`，并检查 audience、origin、endpoint、policy digest 和 lifetime。
3. 双方只在 ServerHello 验证后使用 ephemeral ECDH 计算 shared secret，再按 10.4 的 key schedule 派生方向隔离的 handshake AEAD/Finished keys。任何验证失败都不能继续派生 application traffic key。
4. ClientAuth 是第一条加密握手消息，包含完整 `ClientAuthUnsigned + client_signature`。服务端以自己的 trust/revocation state 验证 client chain、专用 EKU/SAN、active credential、session binding 和 `client_signature`；不能相信客户端自报的 thumbprint/version。
5. 服务端计算并加密 ServerFinished；客户端验证后计算并加密 ClientFinished。Finished MAC 分别覆盖 10.4 定义的 `T2/T3`，任一失败立即关闭，不进入数据面。
6. 服务端验证 ClientFinished 后，双方从最终 `T4` 派生 provisional application traffic keys；客户端尚不能把 channel 标为 active。服务端再以 `challenge_id + session_key + application_channel_credential_id` 原子消费 challenge 并创建 channel state，不能让两个并发握手都 active。
7. CAS 成功后 provisional keys 成为该 active channel 的 traffic keys，服务端发送 server sequence 0 的 `ChannelEstablished`。CAS 失败时服务端最多用 provisional server key/sequence 0 发送一条认证的 replay alert，随后双方删除 keys 且不创建 channel state。客户端只有验证 `ChannelEstablished` 后才标为 active。

服务端 signature 和客户端 signature 都是同一新鲜、角色隔离 transcript 的 PoP。
只发送证书链、证书 thumbprint 或公钥而不签名，不能证明身份。

### 10.4 密钥派生和记录

定义：

```text
derive(secret, label, context, length) =
  HKDF-Expand(secret, encode(label, context), length)

shared_secret   = P-256-ECDH(local_ephemeral_private,
                             peer_ephemeral_public)
handshake_secret = HKDF-Extract(salt=T0, IKM=shared_secret)

c_hs_key       = derive(handshake_secret, "client handshake key", T0, 32)
c_hs_iv        = derive(handshake_secret, "client handshake iv", T0, 12)
s_hs_key       = derive(handshake_secret, "server handshake key", T0, 32)
s_hs_iv        = derive(handshake_secret, "server handshake iv", T0, 12)
c_finished_key = derive(handshake_secret, "client finished", T0, 32)
s_finished_key = derive(handshake_secret, "server finished", T0, 32)

server_finished = HMAC-SHA256(
  s_finished_key, encode("SCO-BROWSER-AC/1 server finished", T2))
T3 = SHA-256(encode("SCO-BROWSER-AC/1 transcript 3",
                   T2, server_finished))
client_finished = HMAC-SHA256(
  c_finished_key, encode("SCO-BROWSER-AC/1 client finished", T3))
T4 = SHA-256(encode("SCO-BROWSER-AC/1 transcript 4",
                   T3, client_finished))

application_secret = derive(handshake_secret,
                            "application secret", T4, 32)
c_app_key = derive(application_secret, "client application key", T4, 32)
c_app_iv  = derive(application_secret, "client application iv", T4, 12)
s_app_key = derive(application_secret, "server application key", T4, 32)
s_app_iv  = derive(application_secret, "server application iv", T4, 12)
```

ClientAuth 和 ClientFinished 使用 `c_hs_key/iv`，handshake sequence 分别为 0 和 1；
ServerFinished 使用 `s_hs_key/iv`、sequence 0。每条加密握手消息使用 AES-256-GCM、
128-bit tag，nonce 为对应 handshake IV XOR `uint32_be(0) || uint64_be(sequence)`，
AAD 是固定编码的 `protocol_version + channel_id + direction +
handshake_message_type + uint64 sequence + ciphertext_length`。application traffic keys
只能在验证 ClientFinished 并得到最终 `T4` 后派生，不能复用 handshake key/IV；
在 channel challenge CAS 成功前它们是 provisional，只能用于一次
`ChannelEstablished` 或 CAS-failure replay alert，不能承载业务 request。

application record frame 固定为：

```text
header = uint16_be(protocol_version)
      || channel_id[32]
      || uint32_be(epoch)
      || uint8(direction)              // 0 client->server, 1 server->client
      || uint64_be(sequence)
      || uint8(record_class)           // application | close
      || uint32_be(ciphertext_length)  // 不含 16-byte GCM tag

frame = header || ciphertext || gcm_tag[16]
nonce = direction_iv XOR (uint32_be(epoch) || uint64_be(sequence))
AAD   = header
```

详细 `inner_kind` 只存在于 AEAD plaintext，不在 header 重复；`record_class` 不泄露
request/challenge/response 类型。client/server application sequence 各自从 0 开始，
`ChannelEstablished` 使用 server sequence 0。v1 的 `epoch` 固定为 0，收到非零值、
重复、回退、跳号、超界、方向错误、长度超过本地/服务端较小上限或非 128-bit tag
均拒绝。WebSocket v1 只支持 ordered/reliable binary frames；WebTransport 需另立 profile。

第一版不做容易产生 epoch/sequence 竞态的 in-place key update。达到时间、record、
字节或 sequence 安全阈值前，服务端发送加密 `RehandshakeRequired` control record；
客户端获取新的 channel challenge，以新 ephemeral key、channel ID 和 traffic keys
建立替代 channel，再关闭旧 channel。旧 channel 在 grace deadline 后只接受 Close，
不能重置 sequence 或延长 absolute lifetime。certificate/session 撤销或 revocation
snapshot 过期时立即关闭，不等待 re-handshake。

ephemeral private key、handshake/application secrets、traffic key/IV 和 sequence state
只保存在当前连接内存，禁止写入 IndexedDB/localStorage。reload、crash、worker restart
或断线后必须丢弃并用新 challenge、ephemeral key 和 channel ID 建立新通道；不能从
持久化旧 sequence 恢复，否则可能造成 nonce reuse。

## 11. 内层请求与现有 proof 的关系

`browser-channel-request-protected` 的第一版规则是：

1. channel AEAD 只保护传输和内层 framing，不改变现有请求认证语义。
2. 内层 request 仍携带适用的 RFC 9421 P-256 signature、request challenge 和 OCRA/POTP；channel terminator 解密后将其按现有 profile 验证。
3. RFC 9530 content digest 对**内层实际 message content bytes**计算；外层 WebSocket frame hash 不能替代 inner digest。
4. channel ID、record sequence 和 transcript hash 由 channel state 验证，防止把同一内层请求复制到另一 channel。
5. SCO 的 internal verify envelope 增加可信 `application_channel` context，但不能把它写入 native `transport.mtls_verified`。

AEAD plaintext 也使用第 10.2 节的 `message/field` encoder。v1 定义：

`inner_kind` 是固定 `uint16` enum：`request-challenge-request`、
`request-challenge-response`、`request`、`response`、`channel-established`、
`rehandshake-required`、`channel-alert` 和 `close`；未知值 fail-closed。

```text
RequestChallengeRequest = encode(
  inner_protocol_version, request_id,
  method, scheme, authority, path, query_component,
  content_type, content_encoding, content_digest,
  audience, authentication_profile, auth_policy_version,
  application_signing_kid, potp_context_id,
  idempotency_key, requested_expires_at
)

RequestChallengeResponse = encode(
  request_id, challenge_id, challenge_value,
  audience, authentication_profile, auth_policy_version,
  time_step, expires_at
)

InnerRequest = encode(
  inner_protocol_version, request_id,
  method, scheme, authority, path, query_component,
  content_type, content_encoding,
  body_length, body_bytes, content_digest,
  audience, authentication_profile, auth_policy_version,
  application_signing_kid,
  potp_context_id, potp_generation, seed_version, potp_response,
  challenge_id, challenge_value, time_step,
  signature_input, signature,
  idempotency_key
)

InnerResponse = encode(
  inner_protocol_version, request_id,
  status_code, content_type, content_encoding,
  body_length, body_bytes, content_digest,
  response_metadata_allowlist
)
```

字段约束：

- `method/authority/path/query_component` 是逻辑 inner HTTP request 的 RFC 9421 derived component bytes；query 保留开头 `?`，不排序、percent-decode 或表单重编码。
- `body_bytes` 是去除 transfer framing 后、执行 `Content-Encoding` 解码前的 message content；`content_digest` 必须是其 SHA-256。`body_length`、record length 和 route limit 必须一致。
- 只允许上面列出的安全字段和版本化 response metadata allowlist；重复字段、未知 critical field、歧义 path/query、多个 digest/signature 或非法编码直接拒绝。
- terminator 从 channel state 派生 session key、tenant、subject、application/channel credential 和 audience。HttpOnly cookie 不进入 inner request，客户端字段不能选择 session/KMS path。
- outer Gateway route 固定到 channel endpoint/audience；terminator 必须检查 inner authority/path 属于该 audience 的服务端 route allowlist，不能让密文绕过 Gateway route policy。
- terminator 基于这些精确 bytes 重建 RFC 9421 signature base 和 OCRA Q。它不能把解密后的值写成普通客户端 header 后再无认证转发。

channel 建立后，`purpose=request` challenge 必须使用加密的
`RequestChallengeRequest/Response` control records。通过 outer
`/v1/auth/challenges` 获取会向 TLS termination Gateway 暴露 inner target metadata，
不属于该 profile。challenge service 仍使用相同服务端状态机和原子消费语义。

这样既获得证书认证的加密通道，又不因为一次握手成功就把每请求 challenge、
请求绑定和原子 replay 保护删除。高风险 route 还可以叠加 user-POTP/step-up。

## 12. Gateway 和 SCO 验证契约

Gateway 可以检查 outer TLS、WebSocket upgrade、Origin、frame size、rate limit、
endpoint 和自身路由，但不能把客户端 header 中的 certificate、channel ID 或
身份声明作为真相。

Gateway 转发给 channel terminator/SCO 的 envelope 至少绑定：

```text
gateway_id
gateway_key_id
outer_origin
outer_authority
channel_endpoint
audience
authentication_profile
auth_policy_version
websocket_connection_id
frame_direction
frame_sequence_hash
outer_frame_hash
gateway_can_decrypt = false
issued_at / expires_at
```

channel terminator 负责解析握手和 record、验证 application certificates、解密
inner request，并将以下可信上下文交给 SCO：

```text
channel_id
channel_profile
transcript_hash
record_epoch / record_sequence
application_channel_credential_id
client_certificate_thumbprint
server_certificate_thumbprint
client_trust_bundle_version / client_revocation_version
server_trust_bundle_version / server_revocation_version
inner_request_components
inner_signature_fields
inner_potp_fields
exact_inner_request_bytes
gateway_attestation
terminator_id
terminator_key_id
outer_gateway_attestation_hash
inner_request_hash
terminator_issued_at / terminator_expires_at
terminator_signature
```

`channel_*` 字段和 `transport.*` 字段分开存储。native mTLS 的
`client_certificate_*` 仍只表示实际 TLS peer certificate；application-channel
证书不能填入这些字段。outer Gateway 只签 frame/connection attestation；只有持有
terminator service identity 且实际完成解密验证的组件可以签 `terminator_signature`
和设置 `application_channel.verified=true`。

两层 attestation 使用第 10.2 节 encoder：

```text
G = encode("SCO-BROWSER-AC/1 gateway attestation",
           gateway_id, gateway_key_id,
           outer_origin, outer_authority, channel_endpoint,
           audience, authentication_profile, auth_policy_version,
           websocket_connection_id, frame_direction,
           frame_sequence_hash, outer_frame_hash,
           gateway_can_decrypt, issued_at, expires_at)
gateway_signature = configured_gateway_signature(G)
G_hash = SHA-256(encode(G, gateway_signature))

M = encode("SCO-BROWSER-AC/1 terminator attestation",
           G_hash, channel_id, transcript_hash, record_epoch, record_sequence,
           application_channel_credential_id,
           client_certificate_thumbprint, server_certificate_thumbprint,
           client_trust_bundle_version, client_revocation_version,
           server_trust_bundle_version, server_revocation_version,
           inner_request_hash, terminator_id, terminator_key_id,
           issued_at, expires_at)
terminator_signature = configured_terminator_signature(M)
```

`transcript_hash` 固定为最终 handshake `T4`。`outer_frame_hash` 是浏览器完成
WebSocket fragmentation reassembly 后收到/转发的 exact binary message bytes 的
SHA-256；`frame_sequence_hash` 绑定该 connection、direction 和此前有序 frame
链：`H_i = SHA-256(encode(websocket_connection_id, frame_direction, uint64(i), H_(i-1),
outer_frame_hash))`，首条使用 32-byte zero `H_-1`。`inner_request_hash =
SHA-256(encode(inner_kind, exact InnerRequest message bytes))`，
因此覆盖 body、RFC 9421 signature/input、POTP、challenge 和 idempotency fields。

terminator 必须先验证 `G/gateway_signature`，并把其 connection/direction/order/frame
hash 与实际收到的同一 WebSocket binary message 比较成功，才能解密、计算
`inner_request_hash` 和签 `M`。SCO 必须从内部 envelope 精确重建 `G`、`M` 和所有
兄弟 certificate/version/forwarded-auth 字段；terminator 必须传递 exact encoded
InnerRequest bytes，JSON projection 只做可读一致性检查。SCO 同时验两层签名、时间、audience/policy
和 `G_hash` 关联，拒绝把一个
connection 的 outer attestation 与另一个 channel/inner request 拼接。Gateway/
terminator signature algorithm 和 key ID 由内部 service-identity profile 固定，
不能由客户端或 outer frame 选择。

## 13. 撤销、错误和恢复

- handshake 每次检查 credential active 状态、证书有效期和允许的 revocation freshness。
- 已建立 channel 按 channel absolute lifetime、定期状态检查或服务端 revoke event 关闭；不能无限复用旧 channel。
- certificate、application signing credential、POTP context、session 和 channel 可以独立撤销；策略明确级联关系。
- channel frame 的 AEAD 失败、sequence replay、transcript mismatch、未知 profile 或 stale bundle 都 fail-closed。
- 网络断开后不能自动重放未知结果的非幂等 inner request；由业务 idempotency key 决定重试。
- 恢复使用新的 enrollment transaction、channel key 和 certificate，不恢复旧私钥或旧 channel state。

建议使用独立错误域，例如 `SCO-17xx`：

| code/type | 含义 |
| --- | --- |
| `SCO-1700 channel_required` | route 要求 application channel |
| `SCO-1701 channel_unsupported` | 客户端/服务端没有共同 profile |
| `SCO-1702 channel_handshake_invalid` | handshake 编码、版本或 transcript 错误 |
| `SCO-1703 channel_server_untrusted` | server application certificate 不受信 |
| `SCO-1704 channel_client_untrusted` | client application certificate 不受信 |
| `SCO-1705 channel_proof_invalid` | certificate PoP/Finished 验证失败 |
| `SCO-1706 channel_record_invalid` | AEAD、AAD、长度或 framing 错误 |
| `SCO-1707 channel_replayed` | channel/record sequence 重放 |
| `SCO-1708 channel_expired` | channel、certificate 或 binding 过期 |
| `SCO-1709 channel_revoked` | channel/certificate/session 已撤销 |
| `SCO-1710 channel_trust_stale` | trust/revocation bundle 超过 freshness |

这些错误不能复用 `SCO-1601 mtls_required`、`SCO-1602 mtls_untrusted` 或
`mtls_verified` 语义。WebSocket Upgrade 前只有 `channel_required`、
`channel_unsupported` 和 server-side `channel_trust_stale` 可以使用 HTTP envelope；
Upgrade 后使用 [API 状态码文档](04-api-status-codes.md) 定义的加密 `ChannelAlert` 和
generic close。仅有 handshake key 不代表 client 已认证；client certificate、
client signature 和 ClientFinished 全部通过前一律 generic `4401`，详细原因只进
审计。有效 ClientFinished 后的 CAS replay 才可返回认证的 replay alert。
`channel_server_untrusted` 是 client-local 结果，服务端不能返回；AEAD 验证失败时
直接关闭，不能使用当前不可信 record 发送详细 alert。达到 traffic
threshold 使用正常的 `RehandshakeRequired` control record，不产生 HTTP 401。

## 14. 安全边界和验证门禁

### 14.1 必须验证的攻击

- 篡改 ClientHello、ServerHello、证书链、transcript、AAD、ciphertext 和 sequence。
- 重放旧 handshake、旧 channel frame、旧 challenge、旧 Finished 和跨 audience 转发。
- 错误 SAN/EKU/KeyUsage/issuer、过期证书、撤销证书、旧 trust bundle 和 root rotation。
- Gateway 伪造 channel headers、frame attestation、outer path 和客户端证书 metadata。
- Gateway 只转发密文时的丢帧、重复帧、顺序错误和连接切换。
- 同源 XSS、恶意脚本、修改 WASM、替换 trust bundle、恶意 worker 和依赖供应链篡改。
- CSR signature 编码、DER 长度、P1363/DER 转换、Unicode、超大字段和资源耗尽。

### 14.2 发布前产物

- Go/TypeScript/WASM 至少两种独立实现的 byte-level handshake/record vectors。
- 每个 challenge context、activation/handshake transcript、signature bytes、Finished、HKDF output、nonce、AAD、ciphertext、inner request schema 和两层 attestation 的正负向量。
- 浏览器矩阵：WebCrypto ECDSA/ECDH/AES-GCM、WebSocket binary frame、Worker、CSP 和 WASM MIME/cache 行为。
- certificate path、SAN/EKU、revocation、rotation、channel close 和 Gateway opaque-forward 测试。
- 性能预算：首次 handshake RTT/CPU、每 record overhead、WASM 初始化、证书解析、并发 channel、KMS/CAM 影响和 DoS 限制。
- 外部密码学评审、WASM 供应链审计、XSS/CSRF/CORS 评审和终端失陷边界确认。

## 15. 实施顺序

1. 先实现纯协议测试向量和 Go/TypeScript reference，不接真实 CAM。
2. 用 fake CAM 签发专用 client/server application-channel certificate，验证 CSR、PoP、rotation 和 revoke。
3. 在 TypeScript/WebCrypto 中完成最小通道，再将 framing/transcript/X.509 profile 检查替换为 WASM；两者必须通过相同 vectors。
4. 先让 SCO 作为 channel terminator，Gateway 只做 opaque frame forward；不同时支持多个生产 Gateway。
5. 在一个低风险、明确 audience 的 route 上启用 `browser-channel-request-protected`，保留现有 request proof。
6. 完成性能、故障、撤销、供应链和外部安全评审后，再决定是否扩大路由范围。
