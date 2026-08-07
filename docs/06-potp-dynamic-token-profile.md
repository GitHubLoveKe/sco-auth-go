# SCO POTP 动态令牌 Profile

## 1. 目的和术语

本文定义 SCO 如何使用既有的 RFC 6287 OCRA challenge-response 计算内核，而不是再定义一个“哈希加时间戳”的私有算法。`POTP` 是产品能力名称，v1 的可识别 wire profile 是 `SCO-POTP-OCRA/1`。

SCO 同时定义一个独立的用户因子 profile `SCO-USER-OCRA/1`。两个 profile 都使用 OCRA，但密钥、上下文、生命周期、限流和撤销域完全分离。

| 材料 | 持有方 | 作用 | 生命周期 |
| --- | --- | --- | --- |
| P-256 application credential | 客户端 + SCO 公钥记录 | 对具体 HTTP 请求做非对称签名 | 独立轮换、撤销 |
| CAM mTLS credential | native/service 客户端 + CAM/Gateway | 连接层 client authentication | CAM 管理、独立轮换 |
| POTP seed | 客户端安全存储 + SCO/KMS | 生成设备请求级 OCRA response | 每个 session context |
| User-POTP factor | 用户认证器 + SCO/KMS | 登录增强、step-up、恢复 | 独立轮换、撤销 |
| Session | 客户端 cookie/token + SCO | 会话生命周期和策略上下文 | idle/absolute/撤销 |

OCRA response 是共享密钥 MAC，不是公钥数字签名。受保护请求默认必须同时通过 OCRA/POTP 和 P-256 HTTP Message Signature。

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
| Q | 请求上下文 SHA-256 的 32 字节结果；wire 表示为小写 hex 64 字符 |
| Q padding | 按 RFC 6287 右侧补零到 128 字节 |
| T | `floor(unix_seconds / 30)`，8 字节 unsigned big-endian |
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
token_context_id
generation
challenge_id
challenge_value
time_step
method
authority
path
canonical_query
content_digest
expires_at
```

每个字段使用以下无歧义编码：

```text
field = uint16(name_length) || ASCII(name)
      || uint32(value_length) || value_bytes
```

字符串使用 UTF-8，整数使用 unsigned big-endian，二进制摘要使用原始 bytes；字段名称和顺序由 profile 固定，禁止重复字段。`method` 使用大写，`authority`、`path`、`canonical_query` 使用 RFC 9421 HTTP Message Signature profile 的规范化结果，`content_digest` 使用实际 body 的 SHA-256 digest。整个 field sequence 前加入固定 profile domain，然后计算：

```text
request_context_hash = SHA-256(domain || field_sequence)
Q = lower_hex(request_context_hash)
```

SCO 在 OCRA DataInput 中使用 Q 对应的 32 字节摘要并右补零；客户端只使用服务端声明的 profile，不自行改变字段或编码。网关必须基于 rewrite 前实际请求计算这些值，不能相信客户端自报的 query/body 摘要。

### 3.3 Challenge 记录

服务端为每次需要 request proof 的请求创建一次性 challenge。持久记录或 KV 记录至少包含：

```text
challenge_id
value_hash
purpose = request
tenant_id
sid
kid
token_context_id
generation
audience
method
authority
path
canonical_query_hash
content_digest
time_step
issued_at
expires_at
status = issued | consumed | expired | revoked
```

客户端收到 `challenge_id` 和 `challenge_value` 后计算 POTP，并把 challenge ID/value、time step、context ID 和 POTP 纳入 RFC 9421 签名。服务器验证完成后，必须把 challenge 从 `issued` 原子改为 `consumed`；并发请求最多一个成功。POTP 的 30 秒时间步只提供时间上下文，不能替代这个状态转换。

### 3.4 请求头和签名

建议使用以下专用头；除公开的 `kid` 外均纳入敏感字段脱敏：

```text
SCO-Key-Id: <kid>
SCO-Audience: <route audience>
SCO-POTP-Context: <token-context-id>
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
- `content-digest`（无 body 也使用固定的空内容 digest）。
- `sco-key-id`、`sco-audience`、`sco-potp-context`、`sco-challenge-id`、`sco-challenge`、`sco-time-step`。
- `sco-potp` 或其 SHA-256 摘要。

P-256 签名采用 `ECDSA-SHA256`，签名字节固定为 IEEE P1363 `r || s` 64 bytes；RFC 9421 Structured Field 的 byte sequence 传输格式不能误写成无 padding 的 base64url。

### 3.5 服务端验证顺序

1. 检查 TLS、route profile、请求大小和内部 gateway identity。
2. 使用 cookie/bearer 的 token hash 找到可信 session key；不信任客户端单独提交的 `sid`。
3. 检查 session 的状态、idle/absolute expiry、版本和 credential/context 引用。
4. 从 credential 记录取得 P-256 公钥，验证 RFC 9421 签名和完整请求上下文。
5. 检查 POTP context 的 session、credential、generation、状态和 route policy 绑定。
6. 仅在前置绑定和签名通过后读取/解封装对应 `seed_version` 的 seed。
7. 按固定 OCRA suite 重算 response，使用 constant-time compare。
8. 以 challenge ID 和 session/context 绑定条件原子消费 challenge，并更新成功计数。
9. 评估 rotation、step-up 和撤销状态，返回最小 authentication context。

任何失败都不应把 challenge 标为成功消费；针对明显恶意或重复请求可单独增加风险计数，但不能把内部失败细节返回给不可信调用方。

## 4. Seed 生成、下发和存储

### 4.1 生成

首选每个 session context 独立生成 32 字节 seed：

1. 由服务端或 KMS/HSM CSPRNG 生成 seed 和 32 字节 salt。
2. 使用 KMS envelope encryption 保存 seed ciphertext；应用只获得最小的 decrypt/use 权限。
3. 保存 `kms_key_version`、generation、context ID、salt、thumbprint 和过期/撤销元数据。

若采用确定性模式，只能使用 KMS/HSM 中的强密钥作为 IKM，并用 HKDF 做域分离；`tenant_id`、certificate thumbprint、salt 和 context ID 是绑定上下文，不是秘密熵。以下方案禁止：

```text
SHA-256(public_key_hash || public_salt)
```

### 4.2 登录响应一次性 provision

登录成功且满足强认证 policy 后，响应可以包含：

```json
{
  "session": {
    "cookie_set": true,
    "sid": "sid_01...",
    "expires_at": "2026-08-07T20:00:00Z"
  },
  "potp": {
    "profile": "SCO-POTP-OCRA/1",
    "context_id": "ptc_01...",
    "generation": 1,
    "seed": "base64url-encoded-32-byte-seed",
    "provision_id": "prov_01...",
    "expires_at": "2026-08-07T12:01:00Z"
  }
}
```

响应必须 `no-store`，并在客户端确认安全写入后把 context 从 `pending` 置为 `active`。若确认超时，context 自动撤销。seed 不放在 cookie、header、URL、HTML、日志或 telemetry 中。

如果登录响应经过不应接触 seed 的网关，必须使用客户端到 SCO 的端到端 TLS，或使用客户端独立的加密/key-agreement 公钥做 HPKE 封装。应用签名私钥不能兼作加密私钥。

### 4.3 Session 命名空间和拆分存储

v1 的**逻辑粒度**是每个 session 一个 context；物理存储可以先按 session 命名空间实现：

```text
sco:session:index:<token_hash>          -> session_key
sco:session:<session_key>               -> session metadata hash
sco:session:<session_key>:potp:<version> -> envelope ciphertext + KMS metadata
sco:challenge:<challenge_id>            -> challenge hash/context/TTL
```

session metadata 可包含 `subject_id`、`tenant_id`、`kid`、public-key/credential 引用、`token_context_id`、当前 seed version、policy version 和生命周期字段；seed 子键只能存 envelope ciphertext，不能存明文。所有 key 名称和 hash 应避免使用可枚举的用户标识。

当 session 数量或 Redis 权限边界成为瓶颈时，迁移到拆分方案：

- session KV：token hash、生命周期和不可敏感引用。
- Credential store：公钥、证书 thumbprint、状态和撤销版本。
- POTP context store/KMS：加密 seed、generation、计数和轮换状态。
- Challenge KV：一次性 challenge 和原子消费状态。

拆分只改变读取路径，不改变“先验证 session key，再验证公钥签名，最后读取 seed 并消费 challenge”的安全顺序。seed 的解密权限应与普通 session 查询权限分离，并设置短期缓存上限。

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
- `revoked`：不可恢复使用，只能重新 provision。
- `expired`：超过 session/context absolute expiry。

### 5.2 轮换

触发条件包括 session 重建、credential 轮换、时间/请求数阈值、风险事件、管理员操作和 context 接近过期。流程为：

1. 当前 credential 签署 rotation intent，带当前 generation 和原因。
2. 服务端创建新的 context、generation 和 seed，并以一次性安全响应 provision。
3. 客户端确认保存，并使用新 context 完成一次有效 request proof。
4. 服务端原子激活新 context；旧 context 只保留短暂、固定上限的 grace window。
5. 新 context 首次成功或 grace 到期后撤销旧 context。

并发轮换使用 generation compare-and-swap。客户端收到 `required` 后不能无限尝试旧 seed；必须重新读取 context 状态或进入 recovery。

## 6. 用户因子 Profile：`SCO-USER-OCRA/1`

### 6.1 计算和绑定

user factor 使用独立的 32 字节随机 `user_seed` 和 OCRA suite `OCRA-1:HOTP-SHA256-0:QH64`。服务端为 login、credential enrollment、敏感操作或 recovery 创建短 TTL challenge，客户端把下列固定字段编码后计算 SHA-256 作为 Q：

```text
profile
tenant_id
subject_id 或 login_transaction_id
factor_id
generation
purpose
audience
resource
action
challenge_id
challenge_value
expires_at
```

response 为完整 HMAC-SHA-256 的 base64url 无 padding 43 字符。challenge 成功后原子消费；同一 factor 的失败计数、锁定、撤销、审计和恢复码独立维护。user-POTP 不用于普通每请求数据面，除非 route policy 明确要求 step-up。

### 6.2 安全和可用性边界

- 长字符串由认证器、SDK 或受控 UI 生成/粘贴，不作为用户长期记忆的密码。
- 恢复码只显示一次、以哈希保存、单次消费，并触发审计和通知。
- factor 丢失时使用另一 credential、外部 IdP 或管理员恢复；不能把 POTP seed 当作 user factor 恢复材料。
- 如果未来需要离线、时间同步的数字码，应单独定义 RFC 6238 profile，不修改 `SCO-USER-OCRA/1` 语义。

## 7. 路由、失败和安全不变量

- `public-static` 资源不创建 session，不接受或反射认证头，响应可安全缓存。
- `/api/**`、`/auth/**`、`/iam/**` 的受保护路由默认 fail-closed；profile 变更只能由服务端版本化 policy 发布。
- Redis/KV、KMS、credential store、IdP、policy store 或 gateway attestation 无法可靠验证时，不得把失败转换为 allow。
- challenge 只能在 purpose、tenant、audience、session、kid、context、time step 和 HTTP 摘要完全匹配时消费一次。
- token、seed、private key、challenge 明文和完整签名不得进入 URL、日志、错误详情、指标 label 或下游身份头。
- 认证 context 不等于授权结论；resource/action/role 由外部授权层处理。

## 8. 需要交付的验证产物

- RFC 6287 OCRA DataInput、P-256 RFC 9421 签名和 `Content-Digest` 的跨语言正负向量。
- 路径/query/body/重复 header/代理 rewrite/Unicode 边界的 canonicalization 与拒绝向量。
- challenge 并发消费、session fixation、refresh reuse、context rotation、撤销传播和故障 fail-closed 测试。
- 浏览器 WebCrypto non-extractable key、cookie/CSRF、CSP/Trusted Types 和 XSS 风险验证。
- CAM trust bundle、SAN/EKU、证书过期/撤销、TLS 终止和可信 gateway envelope 测试。

## 9. 评审结论

当前方案适合进入原型和协议冻结，但前提是把 OCRA profile、路由策略和 session/context 存储从“实现建议”提升为版本化契约。首版不应同时追求浏览器 mTLS、Ed25519、TOTP、多种 seed 派生和无状态缓存；先交付 P-256 + OCRA、session cookie、CAM 管理的 native mTLS、可插拔身份源和网关可信边界，能显著降低实现分歧和安全误配。
