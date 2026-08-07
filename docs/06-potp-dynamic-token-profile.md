# SCO POTP 动态令牌设计

## 1. 对补充设想的准确建模

本方案将认证材料拆成四类，职责不混用：

| 材料 | 持有方 | 作用 | 是否独立生命周期 |
| --- | --- | --- | --- |
| 客户端证书及对应私钥 | 客户端/设备 | mTLS 通道认证，以及对应用请求签名 | 是 |
| POTP seed | 客户端安全存储 + 服务端 seed 验证上下文 | 结合时间步和服务端 nonce 生成每次不同的长随机样式动态 token | 是 |
| 用户二次 OTP factor | 用户 + 服务端 | 登录、敏感操作的人工 step-up | 是，不能复用 POTP seed |
| Session | 客户端携带 token + 服务端状态 | 维持会话、过期、撤销和策略上下文 | 是，不是秘密证明本身 |

这里的“客户端证书负责签名”应准确理解为：**持有证书对应私钥的客户端执行签名**。X.509 证书本身是公钥和身份约束的载体，不能执行签名。

## 2. POTP 与用户 OTP 的区别

### 2.1 POTP 动态令牌

POTP 是面向客户端/设备请求的动态 token。客户端使用 seed、时间步和服务端一次性 nonce 生成固定长度、看起来随机的字符串；时间窗口负责有效期，nonce 的原子消费负责防重放，服务端成功验证后同一 nonce 不能再次使用。

POTP 不是把一个长期 bearer token 换个名字，也不是简单的 `hash(seed + timestamp)`：

- 必须绑定具体 session、证书、audience 和 HTTP 请求摘要。
- 必须有服务端一次性 nonce/challenge；时间窗口不能替代 nonce 的原子消费。
- 必须与证书签名同时通过，默认不接受 POTP 单独作为设备身份。

### 2.2 用户二次 OTP

用户 OTP 是独立的人工二次认证因子，用于登录加强、密钥轮换、权限提升、恢复等操作。它不能与 POTP 共用 seed、generation、计数器或撤销状态。

首版可采用 RFC 6238 TOTP；如果产品明确要求用户也输入长随机字符串，可以让用户 factor 复用同一 HMAC profile，但必须使用不同的 factor ID、seed、purpose 和失败计数。两者在协议和数据模型上仍保持独立。

## 3. Seed 生成的密码学边界

### 3.1 关键结论

`hash(客户端公钥) + 随机 salt` 都不是秘密。无论 hash 算法多强，只要 salt 和公钥可获得，任何人都可以重算同一个结果。因此不能使用下面的形式作为安全 seed：

```text
seed = SHA-256(public_key_hash || salt)
```

如果客户端需要自行计算 seed，双方必须预先拥有一个真正的共享秘密；如果只有服务端计算，则服务端必须使用 KMS/HSM 中的强密钥。两者不能靠公开公钥和公开 salt“凭空”产生共享秘密。

### 3.2 推荐方案：服务端生成/保护并安全下发

每个 POTP context 创建时：

1. 服务端从 KMS/HSM 选择版本化的 `master_key_v`，不把 key 明文放入应用配置。
2. 使用 CSPRNG 生成 32 字节 `salt` 和不可猜测的 `token_context_id`。
3. 首选直接使用 CSPRNG 生成 32 字节 seed；如果出于无状态重算、审计或密钥代际管理需要使用确定性 seed，则使用带域分离和上下文绑定的 HKDF：

```text
ikm  = master_key_v
prk  = HKDF-Extract(salt, ikm)
info = "SCO/POTP/v1" || tenant_id || cert_thumbprint || token_context_id
seed = HKDF-Expand(prk, info, 32 bytes)
```

4. 服务端保存 seed 的 KMS envelope ciphertext，或保存确定性派生所需的 `salt`、KMS key version、context 元数据和 seed generation；不把明文 seed 写入普通数据库或 Redis。
5. 在已经完成强认证的端到端 HTTPS/mTLS 通道中，将 seed 一次性 provision 给客户端。若公网 TLS 在网关终止，seed provision 必须继续使用到 SCO/客户端的受保护链路，网关不得读取、缓存或记录 seed。客户端必须写入平台安全存储，普通日志和持久化配置不可见。

公钥 hash/证书 thumbprint、tenant 和 context 进入 `info`，作用是域隔离和绑定，不是秘密熵。`salt` 可以存储或返回，但每个 context 必须唯一且不可由调用方任意指定。客户端不需要知道服务端采用了随机生成还是哪一种派生公式，只需要拿到 seed 并按固定的 POTP profile 计算 token。

### 3.3 可选方案：双方已有共享秘密

如果不希望通过响应下发 seed，可以在 enrollment 阶段为设备安全配置一个共享秘密 `device_secret`，之后双方用同一 HKDF 派生 POTP seed。此时：

- `device_secret` 必须通过硬件、受保护注册流程或密钥管理系统安全注入。
- 不能把 `device_secret` 放在公钥、证书扩展、普通环境变量或客户端可读配置中。
- 客户端证书签名 key 和 POTP 共享秘密最好由不同存储/权限保护。

该方案部署复杂度更高，不作为首版默认；即使采用它，客户端也只接收最终 seed，不接收 `device_secret` 或 KDF 参数中的服务端秘密。

### 3.4 不能实现的方案

如果要求“服务端只保留 master key，客户端只拿公钥 hash 和随机 salt，但客户端还要独立计算相同 seed”，在没有额外共享秘密或密钥交换的情况下无法实现。这是信息论上的输入不一致，不是换一种 hash 就能解决的问题。

### 3.5 生成策略建议

| 方案 | 推荐度 | 说明 |
| --- | --- | --- |
| 服务端 CSPRNG 生成 + KMS envelope encryption | 首选 | 语义最简单，seed 真正独立随机；客户端不需要知道派生过程 |
| KMS/HSM master + HKDF/HMAC 确定性派生 | 可选 | 便于按 context 重算；必须保留 key version、salt 和完整域分离，安全性不高于独立随机 seed |
| `hash(cert_thumbprint || salt)` | 禁止 | 输入可公开，任何观察者都能重算，不是秘密 seed |
| 客户端和服务端预置 `device_secret` 后派生 | 高级场景 | 可避免明文 seed provision，但需要独立的安全注入和生命周期管理 |

首版建议采用第一种方案，把证书 thumbprint 作为服务端 context 绑定字段，而不是把它当作 seed 熵来源。

### 3.6 Seed 交换是否需要额外加密

额外加密不是必然需要，关键取决于 seed 是否在可信端到端 TLS 保护范围内：

| 场景 | 建议 |
| --- | --- |
| 客户端与 SCO Auth 直接 HTTPS，且正确验证服务端证书 | TLS 已提供机密性和完整性，不再自定义字段级加密 |
| 客户端与 SCO Auth 端到端 mTLS | TLS 之外通常不需要再加密；mTLS 额外提供客户端身份和通道绑定 |
| TLS 在受信网关终止，网关被允许读取 seed | 技术上可依赖该链路，但应明确网关进入 seed 信任边界，禁止缓存/日志 |
| TLS 在不应看到 seed 的代理/CDN 终止 | 使用客户端到 SCO 的端到端 TLS，或使用 HPKE/独立加密公钥封装 seed |
| HTTP 或未验证服务端证书 | 不存在可靠的“再加密”补救；直接禁止 provision |

如果采用应用层封装，证书的签名私钥不要兼作加密私钥。为客户端增加独立的 encryption/key-agreement key（例如 HPKE/X25519 profile），服务端用其公钥封装 seed；签名 credential 和加密 credential 分开轮换、撤销和存储。

Seed provision 应使用独立 endpoint 和一次性 `provision_id`，seed 放在 TLS 保护的 JSON body 中，不放在 URL、普通 response header 或 cookie 中。客户端保存后调用确认接口；服务端只在确认前的有限窗口允许 pending context，超时自动作废。

## 4. Seed 的生命周期粒度

建议将“每次生成 seed”解释为**每个 POTP context/会话代际生成一次 seed**，而不是每个 API 请求生成一次：

- 每个请求通过不同 challenge 产生不同 POTP token。
- 登录成功、session family 刷新、证书轮换、风险事件或明确的 token context rotation 时创建新 seed。
- 每个请求重新下发 seed 会增加泄露面、网络开销和并发状态复杂度，不能显著提升安全性。

如果产品坚持每个请求新 seed，必须增加一次性安全 provision 流程；该模式应作为高风险专用 profile，而不是默认数据面模式。

## 5. POTP v1 算法轮廓

POTP 不是一个所有实现都默认理解的统一标准名称，因此必须把算法、编码和长度写成版本化 profile。推荐以 HMAC-SHA-256 challenge-response 为基础，并参考 RFC 6287 OCRA 的 challenge-response 思路。

### 5.1 服务端 challenge

challenge 绑定：

```text
token_context_id
nonce_id (challenge_id)
nonce_value (challenge_value)
sid
cert_thumbprint
tenant_id
audience
time_step
method
authority
path
canonical_query_hash
content_digest
issued_at
expires_at
```

服务端返回 `nonce_id` 和 `nonce_value`；服务端仅保存 value hash。nonce TTL 建议 30~60 秒，成功后原子消费；`time_step` 由服务端时间计算并随 profile 固定。实际有效期取 nonce expiry、time window 和签名 `expires` 三者的最早时间。

### 5.2 客户端 token 计算

逻辑输入使用明确的二进制编码或 RFC 9421 的结构化字段，不能依赖 JSON 字段顺序：

```text
message = domain("SCO/POTP/v1")
        || token_context_id
        || nonce_id
        || nonce_value
        || sid
        || cert_thumbprint
        || audience
        || time_step
        || method
        || authority
        || path
        || canonical_query_hash
        || content_digest
        || expires_at

mac = HMAC-SHA-256(seed, message)
token = encode_fixed_length(mac, alphabet, length)
```

默认 `base64url/32` profile 取 HMAC 的前 24 字节并做无 padding base64url 编码，恰好得到 32 字符和 192 bit 输出；默认 `base32/32` profile 取前 20 字节，恰好得到 32 字符和 160 bit 输出。其他长度必须在 profile 中定义精确的 bit extraction 和编码规则，不能由 SDK 自行截字符串。

同一请求还必须由证书对应私钥签署。应用签名至少覆盖 `token_context_id/nonce_id`、time_step、POTP token 的摘要和同一 HTTP request components，防止 token 被从一个请求搬到另一个请求。

### 5.3 固定长度和熵

“指定长度”必须同时指定字符集和最低熵，不能只截取任意字符串：

| 编码 | 建议长度 | 近似熵 | 适用 |
| --- | ---: | ---: | --- |
| base64url | 22 字符 | 132 bit 左右 | 紧凑 API token |
| base64url | 32 字符 | 192 bit 左右 | 推荐默认 |
| base32 | 26 字符 | 130 bit 左右 | 人工复制相对友好 |
| base32 | 32 字符 | 160 bit | 更高余量 |

首版建议 `base64url` 32 字符或 `base32` 26/32 字符，并要求有效熵不低于 128 bit。若支持自定义 alphabet，使用无偏映射/拒绝采样，禁止直接对字节做有偏的取模。不要将 6 位数字 TOTP 的长度规则套用于 POTP。

### 5.4 请求字段

建议使用专用头传输动态 token，并纳入签名覆盖范围：

```text
SCO-POTP-Context: <token-context-id>
SCO-POTP: <fixed-length-token>
SCO-Challenge-Id: <nonce-id>
SCO-Time-Step: <time-step>
```

这些头必须加入网关和日志的敏感字段脱敏列表。不能把 token 放进 URL、Referer 或普通业务日志。

## 6. 服务端验证顺序

1. 验证 TLS；若策略要求 mTLS，验证证书链、SAN、EKU、有效期和撤销状态。
2. 根据证书指纹找到 active credential，并确认 `kid` 一致。
3. 验证 session 状态和 session 与证书/credential 的绑定关系。session 只提供会话上下文，不替代证书证明。
4. 验证 HTTP Message Signature，确认签名覆盖了 POTP token 摘要和完整请求上下文。
5. 按 context 元数据和允许的 time window 重算 POTP token，使用 constant-time compare。
6. 原子消费 nonce，并递增 context 的 `accepted_count`；任何一步失败都不得消费成功状态，成功后 nonce 不能再次使用。
7. 根据时间/请求数阈值生成 `recommended/required` rotation 状态。
8. 执行认证级别和 step-up policy；资源授权由外部授权层完成。
9. 写入审计事件，返回最小身份上下文。

证书签名和 POTP token 默认必须同时满足。若某条低风险路由允许只用证书或只用 session，必须以显式、版本化、可审计的 policy 配置声明，不能由客户端协商降级。

## 7. POTP Context 数据模型

POTP secret 不放在 Session 记录中，建议单独建立 `DynamicTokenContext`：

```text
token_context_id
tenant_id
subject_id
sid
credential_id
cert_thumbprint
kms_key_version
salt
seed_ciphertext_or_derivation_ref
generation
alphabet
token_length
purpose
created_at
expires_at
accepted_count
rotate_after_count
rotate_after_at
status             active | rotating | revoked | expired
last_used_at
```

Session 可以引用 `token_context_id`，但不保存 seed 明文。这样 session 的职责仍是会话生命周期，POTP 的密钥和状态由独立领域管理。

## 8. POTP 轮换和撤销

### 8.1 触发条件

- 新 session 或 session family 建立。
- 证书/credential 轮换。
- 客户端按时间、已成功请求数或本地安全策略主动请求 rotation。
- 服务端策略、重放告警、风险事件或管理员操作触发。
- 网络变化可以作为风险信号，但移动网络 IP 变化本身不应直接视为设备失陷；高风险时要求重新认证或撤销，而不是盲目换 seed。
- context 接近 absolute expiry。

### 8.2 轮换流程

1. 使用当前证书签名 rotation intent，并携带当前 context generation、触发原因和客户端能力。
2. 服务端创建新 `token_context_id`、salt 和 generation。
3. 按强认证策略重新 provision 新 seed。
4. 客户端确认已安全保存并用新 context 生成一次有效 token。
5. 服务端原子激活新 context，给旧 context 一个短暂、明确的 grace window。
6. grace window 到期或新 context 首次成功后撤销旧 context。

并发 rotation 使用 generation compare-and-swap；旧客户端收到 `context_revoked` 后必须重新同步，不能无限尝试旧 token。

### 8.3 服务端轮换通知

服务端可以在认证响应或受保护响应中返回结构化通知，例如：

```json
{
  "potp_rotation": {
    "status": "recommended",
    "reason": "request_count_threshold",
    "current_generation": 3,
    "rotate_before": "2026-08-07T12:30:00Z"
  }
}
```

通知只表示服务端策略状态，不直接携带 seed，也不能由客户端当作已完成轮换。客户端收到 `required` 后调用 provision/rotate endpoint，完成新 seed 确认；服务端状态才是最终依据。若通过响应头传递，必须只接受来自已认证的 SCO/Gateway，并纳入 SDK 的受控 header allowlist。

客户端应使用随机抖动提前轮换，避免大量设备在同一时刻集中 provision。请求次数阈值由服务端记录和判断，客户端本地计数只能作为提前触发信号，不能决定服务端是否接受旧 context。

## 9. 用户二次 OTP 数据模型

用户 factor 独立保存：

```text
factor_id
tenant_id
subject_id
factor_type          totp | user-potp | recovery-code
seed_ciphertext
kms_key_version
algorithm
period_or_challenge_policy
generation
last_accepted_counter
failed_attempts
locked_until
status
created_at
rotated_at
```

用户 OTP 的 `factor_id`、seed、generation、失败计数和撤销不与 `DynamicTokenContext` 共享。step-up token 要绑定动作和资源，避免用户刚验证过一次 OTP 后被任意接口复用。

## 10. 失败和泄露处置

- POTP token 泄露但证书私钥未泄露：token 只能在其 challenge、session 和请求上下文内使用；立即撤销 context 仍是可选的风险响应。
- 证书私钥泄露但 POTP seed 未泄露：撤销 credential、证书和关联 session/context，重新 enrollment。
- 两者同时泄露：按设备完全失陷处理，撤销所有关联材料，要求用户二次认证或管理员恢复。
- KMS master key 泄露：切换 key version、重新生成所有受影响 context，撤销旧 generation，并进行事件响应。
- 用户 OTP 泄露：只撤销用户 factor 和相关 step-up token，不应无条件修改设备 credential，除非风险策略要求。

## 11. 必须冻结的 POTP 参数

- profile 名称和版本，例如 `SCO-POTP/1`。
- HMAC 算法和 seed 长度。
- `alphabet`、token length 和最低熵。
- seed context 的创建时机：登录、每个 session、每次 rotation，还是高风险动作。
- POTP 是否每个请求都必需，哪些路由可只需证书签名。
- challenge TTL、并发消费语义和 grace window。
- seed provision 是否只走 TLS，还是使用 HPKE/密钥交换进行二次封装。
- 用户二次 OTP 首版采用 TOTP 还是同 profile 的独立 user-potp。

## 12. 推荐首版默认值

| 项目 | 推荐值 |
| --- | --- |
| seed | 服务端 CSPRNG 生成 32 字节并用 KMS envelope encryption 保护；每个 POTP context 一份 |
| salt | CSPRNG 32 字节；服务端生成，不接受客户端指定 |
| context binding | tenant + cert thumbprint + session family + context ID |
| token MAC | HMAC-SHA-256 |
| token 编码 | base64url 32 字符，或 base32 32 字符 |
| 最低熵 | 128 bit |
| time step | 30 秒；允许最多一个窗口偏差（按网络/设备策略调整） |
| challenge | 32 字节随机 value，TTL 45 秒，一次性原子消费 |
| 证明组合 | mTLS/证书签名 + POTP；session 只提供会话状态 |
| 用户二次 OTP | 独立 RFC 6238 TOTP factor，step-up token 一次性且动作绑定 |
| seed 轮换 | 新 context 首次成功后撤销旧 context，最多短暂 grace window |
| 轮换通知 | 服务端返回结构化 `recommended/required` 状态；客户端带抖动主动轮换 |
