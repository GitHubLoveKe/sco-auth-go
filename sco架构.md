> 状态：原始需求草案。完整评审、修正版架构、POTP profile、接口状态码和实施顺序见 [README.md](README.md) 与 `docs/`；本文保留作为需求来源，不作为实现协议。

中文名：SCO 零信任认证架构
英文名：SCO Zero-Trust Auth
仓库项目名：sco-auth 或 sco-gateway
命名解析：
S (Session)：状态维持，负责业务的连贯与滑动过期。
C (Certificate)：证书锚定，无论是 mTLS 还是 Web Crypto，证书是防横向移动的绝对信任根基。
O (OTP)：动态防伪，基于时间窗口的轻量级哈希，负责防重放与高频性能。


1. 客户端生成密钥对
2. 登录时候使用私钥签名，带上对应公钥，给到服务端
3. 服务端验证签后，验证账密，账密正确，创建session，将用户信息，公钥存入session，使用公钥hash+随机盐值生成otp-seed，存入session下，返回客户端seed和session
4. 客户端使用seed生成otp，请求生成nonce值，使用私钥签名
5. 服务端验证签后，nonce在redis中匹配，没有存入redis，有就拒绝，记录异常次数
6. nonce使用类似雪花算法，尽量避免碰撞
7. seed轮换，seed设置1~2个周期重叠，允许期间使用old_seed, 由客户端定时，或者在出现异常等情况，由客户端发起轮换请求，或者服务器响应头里通知客户端发起轮换
8. session设置滑动窗口，请求进入后更新
9. 设计支持nginx，apisix等的认证接口，验签，otp验证
10. 按照sdk设计，在不同开发语言中，通过引用就能快速使用
11. 预想各种情况，设计返回状体码，并生成list,方便查阅
12. 设计支持https，mtls，http,tls，lts/http/https模式客户端使用本地证书，通过指定或者生成，mtls下支持使用mtls证书
13. sdk支持灵活配置时间，证书，返回，认证方法等，先不要搞得太复杂，完成通用设计验证
