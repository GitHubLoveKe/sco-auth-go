# SCO POTP 动态令牌 Profile

## 1. 目的和术语

本文定义 SCO 如何使用既有的 RFC 6287 OCRA challenge-response 计算内核，而不是再定义一个“哈希加时间戳”的私有算法。`POTP` 是产品能力名称，v1 的可识别 wire profile 是 `SCO-POTP-OCRA/1`。

SCO 同时定义一个独立的用户因子 profile `SCO-USER-OCRA/1`。两个 profile 都使用 OCRA，但密钥、上下文、生命周期、限流和撤销域完全分离。

| 材料 | 持有方 | 作用 | 生命周期 |
| --- | --- | --- | --- |
| P-256 application credential | 客户端 + SCO 公钥记录 | 对具体 HTTP 请求做非对称签名 | 独立轮换、撤销 |
| CAM mTLS credential | native/service 客户端 + CAM/Gateway | 连接层 client authentication | CAM 管理、独立轮换 |
| Application-channel credential | 浏览器 + SCO/CAM | `SCO-BROWSER-AC/1` 内层握手 certificate PoP | 独立轮换、撤销 |
| Channel ephemeral key/record key | 浏览器 + channel terminator | 每个应用通道的前向保密和 AEAD | channel lifetime、re-handshake、关闭 |
| POTP seed | 客户端安全存储 + SCO/KMS | 生成设备请求级 OCRA response | 每个 session context |
| User-POTP factor | 用户认证器 + SCO/KMS | 登录增强、step-up、恢复 | 独立轮换、撤销 |
| Session | 客户端 cookie/token + SCO | 会话生命周期和策略上下文 | idle/absolute/撤销 |

OCRA response 是共享密钥 MAC，不是公钥数字签名。受保护请求默认必须同时通过 OCRA/POTP 和 P-256 HTTP Message Signature。application-channel certificate 的 transcript signature 和 record AEAD 是另一层，只能叠加，不能把证书或 channel key 当作 POTP seed。

## 2. RFC 6287 的使用边界

RFC 6287 是 Informational 文档，定义 `OCRA = CryptoFunction(K, DataInput)`、`OCRASuite` 和 `DataInput`，但不定义 HTTP 协议。SCO 必须补充以下内容：

- `Q` 如何由 challenge、session、audience 和实际 HTTP 请求生成。
- challenge 的 TTL、purpose、绑定关系、重放检测和原子消费。
- route profile 是否要求 POTP，以及 login/bootstrap 时没有既有 seed 的例外。
- seed provision、KMS 保护、session 绑定、轮换和撤销。
- 完整 HMAC 输出如何编码，以及跨语言实现的 test vectors。

不能把自定义的 `domain || fields` 直接称为 OCRA DataInput。OCRA DataInput 必须遵循 RFC 6287 的结构：

```text
OCRASuite || 0x00 || [C] || Q(128 bytes) || [P] || [S] || [T]
```

v1 不使用 `C`、`P` 或 `S`；所有请求绑定字段先进入 `Q` 的摘要。实现必须按照 RFC 6287 的字节顺序和本文件的 Q 映射生成向量，不直接复制未经核验的历史示例代码。

## 3. 设备请求 Profile：`SCO-POTP-OCRA/1`

### 3.1 固定参数

| 参数 | v1 值 |
| --- | --- |
| OCRASuite | `OCRA-1:HOTP-SHA256-0:QH64-T30S` |
| K | 每个 context 独立的 32 字节随机 seed |
| Q | 请求上下文 SHA-256 的 32-byte 结果；wire 表示为小写 hex 64 字符 |
| Q decoding/padding | 先把 64 个 ASCII hex 字符解码为 32 bytes，再按 RFC 6287 右侧补零到 128 bytes；禁止把 64 个 ASCII bytes 直接补零 |
| T | challenge 签发时由服务端计算并持久化的 `floor(issued_unix_seconds / 30)`，客户端必须原样使用；8 字节 unsigned big-endian |
| C/P/S | 不使用 |
| response | 完整 32 字节 HMAC-SHA-256，不做十进制截断 |
| 默认编码 | base64url，无 padding，固定 43 字符 |
| challenge value | CSPRNG 生成 32 字节；传输使用 base64url 无 padding |
| challenge TTL | 默认 45 秒；不得超过 route policy 上限 |

`HOTP-SHA256-0` 表示完整 HMAC 输出。由于历史 OCRA 实现对 `t=0` 和编码存在差异，SCO 必须在 discovery、profile 文档和向量中同时声明完整输出语义；不通过“看起来像 OCRA”来推断兼容性。

### 3.2 请求上下文编码

`Q` 的输入不能依赖 JSON 字段顺序、语言默认字符串编码或代理自定义拼接。先生成以下固定顺序的 typed field 序列：

```text
profile
purpose
tenant_id
audience
sid
kid
potp_context_id
generation
seed_version
authentication_profile
auth_policy_version
challenge_id
challenge_value
time_step
method
authority
path
query_component
content_digest
content_type
content_encoding
expires_at
```

domain 和每个字段使用以下无歧义编码：

```text
domain = ASCII("SCO-POTP-OCRA/1") || 0x00
field = uint16(name_length) || ASCII(name)
      || uint32(value_length) || value_bytes
```

字段名称、顺序和是否必需由 profile 固定，禁止重复或未知字段；name 最长 64 bytes，单个 value 最长 8192 bytes；`uint16/uint32` 长度字段均为 unsigned big-endian。值编码为：

- `generation`、`seed_version`、`time_step`、`expires_at` 使用 8-byte unsigned big-endian；`expires_at` 是 Unix 秒。
- `challenge_value` 和 `content_digest` 使用原始 32 bytes；其他 ID/profile/version 字段限制为 ASCII。
- `method`、`authority`、`path`、`query_component` 直接使用 RFC 9421 derived component 的 UTF-8 bytes。method 不改变大小写；query 保留开头的 `?`，不排序、不 percent-decode。
- `content_digest` 是 RFC 9530 `Content-Digest` 中唯一 `sha-256` member 的原始 digest bytes，输入为去除 transfer framing 后、任何 `Content-Encoding` 解码前的 message content；无 content 使用空 bytes 的 SHA-256。
- `content_type`、`content_encoding` 使用实际字段值；缺失时编码为长度为 0 的 value。Gateway 不得在验证前后重压缩或改写 content。

整个 field sequence 前加入固定 domain，然后计算：

```text
request_context_hash = SHA-256(domain || field_sequence)
Q = lower_hex(request_context_hash)
```

Q 不是请求头，也不是客户端可自报的字段；双方从同一组已绑定字段独立重算。线路上的内部 Q 表示（仅用于 test vector/debug metadata）固定为 64 个小写 hex 字符，不作为认证输入信任。OCRA 计算先 hex-decode 得到 32 bytes，再右补 96 个 `0x00`；DataInput 固定为 `ASCII(OCRASuite) || 0x00 || Q_padded || T_uint64_be`，T 必须使用 challenge 签发时持久化的值，即使验证跨过 30 秒边界也不改变。客户端只使用 challenge 返回的 profile/policy/time_step，不自行改变字段或编码。Gateway 必须基于 rewrite 前实际请求计算这些值，不能相信客户端自报的 query/content digest。

### 3.3 Challenge 记录

服务端为每次需要 request proof 的请求创建一次性 challenge。`channel-establish`
使用独立 schema 和同一类短期原子 store，但不是 OCRA request proof；POTP 记录至少包含：

```text
challenge_id
value_hash
purpose = request
tenant_id
sid
kid
potp_context_id
generation
seed_version
audience
authentication_profile
auth_policy_version
method
authority
path
query_component_hash
content_digest
content_type
content_encoding
time_step            request/seed-confirm only; user-POTP 不进入 OCRA DataInput
issued_at
expires_at
status = issued | consumed | expired | revoked
```

客户端对 `purpose=request` 的 challenge 计算 POTP，并把 challenge ID/value、time step、`potp_context_id`、profile 和 policy version 纳入 RFC 9421 签名。该 request proof 验证完成后，服务端必须把 request challenge 从 `issued` 原子改为 `consumed`；并发请求最多一个成功。`channel-establish` challenge 绑定 application-channel credential、endpoint、audience 和 channel policy，并进入 `SCO-BROWSER-AC/1` transcript；它只有在另一个明确 profile 要求时才进入 OCRA/RFC 9421，并由 channel profile 在 ClientFinished 后与 channel state 原子创建/消费，不得被当作普通 request challenge。POTP 的 30 秒时间步只提供时间上下文，不能替代任一原子状态转换。

### 3.4 请求头和签名

建议使用以下专用头；除公开的 `kid` 外均纳入敏感字段脱敏：

```text
SCO-Key-Id: <kid>
SCO-Audience: <route audience>
SCO-Auth-Profile: <server-selected-profile>
SCO-Auth-Policy-Version: <server-selected-version>
SCO-POTP-Context: <potp-context-id>
SCO-POTP: <base64url 43-char response>
SCO-Challenge-Id: <challenge-id>
SCO-Challenge: <base64url challenge value>
SCO-Time-Step: <uint64>
Content-Digest: sha-256=:...:
Signature-Input: ...
Signature: ...
```

RFC 9421 covered components 至少包含：

- `@method`、`@authority`、`@path`、`@query`。
- `content-digest`，以及存在时的 `content-type`、`content-encoding`。
- `sco-auth-profile`、`sco-auth-policy-version`、`sco-key-id`、`sco-audience`、`sco-potp-context`、`sco-challenge-id`、`sco-challenge`、`sco-time-step`。
- `sco-potp`，不使用未定义的“POTP 摘要”替代字段。

P-256 签名算法标识固定为 `ecdsa-p256-sha256`，签名字节固定为 IEEE P1363 `r || s` 64 bytes；RFC 9421 Structured Field 的 byte sequence 传输格式不能误写成无 padding 的 base64url。`created/expires` 是 Structured Field Integer Unix 秒，`keyid` 必须与 session 中的 `kid` 及 `SCO-Key-Id` 回显一致。

### 3.5 服务端验证顺序

1. 检查 TLS、route profile、请求大小和内部 gateway identity。
2. 使用 cookie/bearer 的 token hash 找到可信 session key；不信任客户端单独提交的 `sid`。
3. 检查 session 的状态、idle/absolute expiry 和版本，并从服务端状态派生 credential ID、`kid`、POTP context ID、generation、seed version 和 auth policy version。
4. 从派生的 credential 记录取得 P-256 公钥，验证 RFC 9421 签名和完整请求上下文；客户端回显字段只做一致性检查。
5. 检查服务端派生 POTP context 的 session、credential、generation、状态和 route policy 绑定。
6. 仅在前置绑定和签名通过后，按 session 派生的 seed version 读取/解封装 seed；客户端值不能选择 KV/KMS path。
7. 按固定 OCRA suite 重算 response，使用 constant-time compare。
8. 以 challenge ID 和 session/context 绑定条件原子消费 challenge，并更新成功计数。
9. 评估 rotation、step-up 和撤销状态，返回最小 authentication context。

任何失败都不应把 challenge 标为成功消费；针对明显恶意或重复请求可单独增加风险计数，但不能把内部失败细节返回给不可信调用方。

## 4. Seed 生成、下发和存储

### 4.1 生成

首选每个 session context 独立生成 32 字节 seed：

1. 由服务端或 KMS/HSM CSPRNG 生成 seed；只有确定性派生模式才额外需要 32-byte salt。
2. 使用 KMS data key + AES-256-GCM 做 envelope encryption，或使用提供等价 AEAD/encryption-context 语义的 KMS 原生接口；应用只获得最小 decrypt/use 权限。
3. envelope 至少保存 `envelope_version`、`kms_key_uri`、`kms_key_version`、`wrapped_dek`、`aead=AES-256-GCM`、12-byte nonce、ciphertext、tag 和 `aad_hash`。
4. AAD 使用同一 typed-field 编码绑定 `tenant_id + session_key + potp_context_id + generation + seed_version + credential_id + profile`；任何字段不匹配都必须解密失败，防止 ciphertext swap。
5. rotation 以 generation CAS 原子切换 envelope；明文 seed 只在计算期间短暂存在，禁止进入 Redis、日志、core dump 或长 TTL 通用缓存。

若采用确定性模式，只能使用 KMS/HSM 中的强密钥作为 IKM，并用 HKDF 做域分离；`tenant_id`、certificate thumbprint、salt 和 context ID 是绑定上下文，不是秘密熵。以下方案禁止：

```text
SHA-256(public_key_hash || public_salt)
```

### 4.2 每个新 Session 的登录 provision

每个创建新 session 的成功 login transaction 都创建独立 context，并在该 transaction 响应中逻辑一次包含：

```json
{
  "session": {
    "delivery": "http-only-cookie",
    "sid": "sid_01...",
    "expires_at": "2026-08-07T20:00:00Z"
  },
  "potp_provision": {
    "profile": "SCO-POTP-OCRA/1",
    "potp_context_id": "ptc_01...",
    "generation": 1,
    "seed_version": 1,
    "status": "pending",
    "seed": "base64url-encoded-32-byte-seed",
    "provision_id": "prov_01...",
    "confirmation_endpoint": "/v1/auth/potp/confirm",
    "confirm_expires_at": "2026-08-07T12:01:00Z"
  },
  "auth_policy_version": "auth-policy-1"
}
```

响应必须 `no-store`。`login_transaction_id + Idempotency-Key + kid` 固定该 pending 结果；TTL 内安全重试只能返回同一 transaction 结果。客户端导入 seed 后，通过 session、P-256 signature 和 pending seed 的 OCRA `seed-confirm` proof 调 `/v1/auth/potp/confirm`，服务端原子把 context 置为 `active`；confirm 响应不返回 seed。若确认超时，session/context 一并撤销，客户端重新 login。seed 不放在 cookie、header、URL、HTML、日志或 telemetry 中，也不存在读取旧 seed 的补发接口。

v1 把受控 TLS termination Gateway 纳入 seed 信任边界，并要求禁用响应缓存/日志、使用内部 mTLS。部署不允许 Gateway 接触 seed 时，该响应必须 TLS passthrough/直达 SCO。HPKE 留作后续 profile，必须先登记独立 recipient key、suite、envelope 和 rotation；application signing 私钥不能兼作加密私钥。

启用 `SCO-BROWSER-AC/1` 时，POTP seed 仍属于现有 session context；channel
certificate、ephemeral ECDH key 和 record key 是独立材料。若 Gateway 只转发 channel
密文，SCO/channel terminator 必须在解密后的 inner request 上重新计算 RFC 9530
`Content-Digest`、RFC 9421 covered components 和 OCRA Q；outer WebSocket frame
hash 不能替代 inner digest。channel transcript/sequence 由 AEAD state 绑定，不能
修改既有 seed 或将 channel certificate 当作 OCRA key。

### 4.3 Session 命名空间和拆分存储

v1 的**逻辑粒度**是每个 session 一个 context；物理存储可以先按 session 命名空间实现：

```text
sco:session:index:<token_hash>          -> session_key
sco:session:<session_key>               -> session metadata hash
sco:session:<session_key>:potp:<generation> -> AEAD envelope + KMS metadata
sco:challenge:<challenge_id>            -> challenge hash/context/TTL
```

session metadata 可包含 `subject_id`、`tenant_id`、`kid`、public-key/credential 引用、`potp_context_id`、当前 generation/seed version、auth policy version 和生命周期字段；seed 子键只能存 AEAD envelope，不能存明文。所有 key 名称和 hash 应避免使用可枚举的用户标识。

当 session 数量或 Redis 权限边界成为瓶颈时，迁移到拆分方案：

- session KV：token hash、生命周期和不可敏感引用。
- Credential store：公钥、证书 thumbprint、状态和撤销版本。
- POTP context store/KMS：加密 seed、generation、计数和轮换状态。
- Challenge KV：一次性 challenge 和原子消费状态。

拆分只改变读取路径，不改变“先验证 session key，从 session 派生 credential/context/version，再验证公钥签名，最后读取 seed 并消费 challenge”的安全顺序。seed 的解密权限应与普通 session 查询权限分离，并设置短期缓存上限。

## 5. POTP context 生命周期

### 5.1 状态

```text
pending -> active -> rotating -> active
   |         |          |
   +-------> revoked <---+
                         |
                       expired
```

- `pending`：seed 已生成或登录响应已发出，但客户端尚未确认安全保存。
- `active`：可以为符合 route policy 的请求生成 response。
- `rotating`：新旧 generation 在明确的短 grace window 内协作。
- `revoked`：不可恢复使用，只能重新 login、rotation 或 recovery 创建新 generation。
- `expired`：超过 session/context absolute expiry。

### 5.2 轮换

触发条件包括 session 重建、credential 轮换、时间/请求数阈值、风险事件、管理员操作和 context 接近过期。流程为：

1. 当前 credential 签署 rotation intent，带当前 generation 和原因。
2. 服务端创建新的 context、generation 和 seed，并在该 rotation transaction 响应中逻辑一次返回新 seed。
3. 客户端确认保存，并使用新 context 完成 seed-confirm 和一次有效 request proof。
4. 服务端原子激活新 context；旧 context 只保留短暂、固定上限的 grace window。
5. 新 context 首次成功或 grace 到期后撤销旧 context；旧 seed 不再补发。

并发轮换使用 generation compare-and-swap。客户端收到 `required` 后不能无限尝试旧 seed；必须重新读取 context 状态或进入 recovery。

## 6. 用户因子 Profile：`SCO-USER-OCRA/1`

### 6.1 计算和绑定

`UserPotpFactor` 使用独立的 32-byte 随机 `user_seed` 和 OCRA suite `OCRA-1:HOTP-SHA256-0:QH64`。服务端为 login、credential enrollment、敏感操作或 recovery 创建短 TTL challenge，客户端使用第 3.2 节同一 field 编码规则，但固定 domain 为 `ASCII("SCO-USER-OCRA/1") || 0x00`，并按以下顺序计算 SHA-256 作为 Q：

```text
profile
tenant_id
subject_id 或 login_transaction_id
factor_id
generation
purpose
audience
auth_policy_version
resource
action
challenge_id
challenge_value
expires_at
```

其中 generation 使用 8-byte unsigned big-endian，`expires_at` 使用 Unix 秒，challenge value 使用原始 32 bytes，其余字段使用长度前缀 ASCII/UTF-8。SHA-256 结果在线路上编码为 64 个小写 hex 字符；进入 OCRA 前 hex-decode 为 32 bytes 并右补零到 128 bytes。response 为完整 HMAC-SHA-256 的 base64url 无 padding 43 字符。challenge 成功后原子消费；同一 factor 的失败计数、锁定、撤销、审计和恢复码独立维护。user-POTP 不用于普通每请求数据面，除非 route policy 明确要求 step-up。

### 6.2 安全和可用性边界

- 长字符串由认证器、SDK 或受控 UI 生成/粘贴，不作为用户长期记忆的密码。
- 恢复码只显示一次、以哈希保存、单次消费，并触发审计和通知。
- factor 丢失时使用另一 credential、外部 IdP 或管理员恢复；不能把 POTP seed 当作 user factor 恢复材料。
- user-POTP 与设备 POTP 若保存在同一应用/终端，只提供独立 key/purpose 域，不视为独立设备 MFA。
- 如果未来需要离线、时间同步的数字码，应单独定义 RFC 6238 profile，不修改 `SCO-USER-OCRA/1` 语义。

## 7. 路由、失败和安全不变量

- `public-static` 资源（含 `.wasm`）不创建 session，不接受或反射认证头，响应可安全缓存；普通 Web 中的 WASM 只继承静态 origin 的代码分发信任，只有独立认证分发的打包 artifact 才能承载独立初始 trust anchor。
- `/api/**`、`/auth/**`、`/iam/**` 的受保护路由默认 fail-closed；profile 变更只能由服务端版本化 policy 发布。
- Redis/KV、KMS、credential store、IdP、policy store 或 gateway attestation 无法可靠验证时，不得把失败转换为 allow。
- challenge 只能在 purpose、tenant、audience、session、kid、context、time step 和 HTTP 摘要完全匹配时消费一次。
- `channel-establish` challenge 还必须绑定 application-channel credential、endpoint、channel profile 和 lifetime，并被后续 transcript 覆盖；它不预先绑定尚未生成的 transcript。channel certificate/record/trust/revocation 任一项无法确认时，不能回退到普通 WebSocket 或 session-only。
- token、seed、private key、challenge 明文和完整签名不得进入 URL、日志、错误详情、指标 label 或下游身份头。
- 认证 context 不等于授权结论；resource/action/role 由外部授权层处理。

## 8. 需要交付的验证产物

- RFC 6287 OCRA DataInput、P-256 RFC 9421 签名和 `Content-Digest` 的跨语言正负向量。
- 路径/query/body/重复 header/代理 rewrite/Unicode 边界的 canonicalization 与拒绝向量。
- challenge 并发消费、session fixation、refresh reuse、context rotation、撤销传播和故障 fail-closed 测试。
- 浏览器 WebCrypto non-extractable key、cookie/CSRF、CSP/Trusted Types 和 XSS 风险验证。
- CAM trust bundle、SAN/EKU、证书过期/撤销、TLS 终止和可信 gateway envelope 测试。
- `SCO-BROWSER-AC/1` 的 CSR/证书链、server/client transcript PoP、HKDF/AES-GCM record、sequence replay、re-handshake、WASM/WebCrypto bridge 和 opaque Gateway forward 测试。

## 9. 评审结论

当前方案适合进入原型和协议冻结，但前提是把 OCRA profile、路由策略、seed-confirm、session/context 存储和可选 `SCO-BROWSER-AC/1` 的 handshake/record 从“实现建议”提升为版本化契约。浏览器 application channel 不应被描述为原生 mTLS，也不能与 native mTLS、HPKE 或 application signing key 混用；先完成独立向量、WASM/WebCrypto 边界和 Gateway opaque-forward 验证，再决定是否进入生产 profile。
