# DN7 用户名与验证注册

[English](enrollment.md) · **简体中文** · [浏览器接口](api.zh-CN.md)

## 可用范围

公网保持关闭注册。正式 WebApp 接口未挂载注册、平台登录和改名。仅在隔离的本机环境使用回环来源和专用验证适配器。旧库升级后地址表为空，不从测试账户、原邮箱或昵称推断归属。

| 本机同源模式 | GET /auth/registration | 可用操作 |
| --- | --- | --- |
| 默认测试模式 | `{"mode":"local"}` | 仅用外部邮箱创建旧版测试账户，不能占用 DN7 名称 |
| 指定 `--signup-socket /绝对路径/私有套接字` | `{"mode":"verified"}` | 使用验证注册，关闭旧版注册接口 |

本机模式在单库中提交。开放前仍需独立副本确认归属、生产防滥用和真实验证渠道。请求失败或响应不可验证时，客户端不得降级为旧版注册。

## 注册与登录

路径相对 `/api/v1`。沿用[浏览器接口](api.zh-CN.md)的来源、会话和错误处理。每个账号有永久 UID 和唯一当前登录地址。平台身份和规范化后的辅助邮箱分别最多绑定一个已验证账号。

1. 向 `POST /auth/signup/start` 提交 `{source:"web",name,auxiliary_email}` 或 `{source:"mini",platform_code,auxiliary_email}`。成功返回 202 和 `{challenge_id,email,expires_at}`，暂不占用名称。小程序经适配器核验后分配 wx 加 8 位随机小写字母或数字。辅助邮箱不得属于 dn7.cn 或其子域。每分钟同一辅助邮箱最多申请 3 次，全局 60 次。
2. 向 `POST /auth/signup/verify` 提交 `{challenge_id,code}`，保留六位验证码开头的零。成功返回 200 和单次 `{grant}`。错误 5 次后失效。申请、验证码和凭证共用申请时起 10 分钟的期限，重启后失效。凭证仅用于本次注册，不能登录或访问资产。
3. 向 `POST /auth/signup/finish` 提交 `{challenge_id,grant,password}`。服务端复核凭证及名称可用性，在同一事务中建号。201 仅返回 `{email}`，使用完整地址和密码另行登录。客户端不持久化验证码、凭证或密码。
4. 向 `POST /auth/mini/login` 提交全新的 `{platform_code}`。已绑定身份取得原 UID 的正常会话，改名后同样有效。未绑定返回 404，重复注册已绑定身份返回 409，均不覆盖原账户资料。改密时所有浏览器和小程序会话一并撤销。

请求私有适配器验证身份前，Server 会记录登录代次。验证期间若该账号完成绑定、被暂停、解除暂停或注销全部会话，迟到的回执无法新建会话，须重新获取一次性凭证。其他账号的变更不影响本次登录。

## 绑定已有账号

仅在验证注册模式开放，公网入口关闭。双方都要核对完整账号，只在自己持有的设备上输入代码。所有凭证仅在内存中短时使用，禁止放入网址、日志、截图或共享存储。

1. 已登录网页通过 `GET /account/mini` 取得 `{account,linked,method}`。已启用验证器时使用 `authenticator`，其余使用已验证辅助邮箱 `email`。网页写操作要求原会话和 CSRF 令牌。向 `POST /account/mini/start` 提交 `{current_password,confirm:true}`，201 响应额外包含 `challenge_id,link_code,observed_at,expires_at`。密码复核后新请求替换旧请求。每分钟每账号最多 3 次，全局最多 60 次。
2. 小程序在未登录时输入 8 位绑定码，向 `POST /auth/mini/link/preview` 提交 `{link_code,platform_code}`，200 返回 `{account,proof,observed_at,expires_at}`。展示完整账号让用户确认。临时证明不能注册、登录或读取资产。
3. 用户确认后，向 `POST /auth/mini/link/approve` 提交 `{proof,account,platform_code,confirm:true}`。必须使用同一身份的全新平台凭证。200 仅返回一次 `{approval_code,observed_at,expires_at}`。预览及批准合计每分钟最多 120 次身份核验，两次响应都不产生登录会话。
4. 回到原网页输入小程序显示的 8 位确认码和 6 位验证码，核对退出提醒后向 `POST /account/mini/confirm` 提交 `{challenge_id,approval_code,factor_code,confirm:true}`。204 表示已在同一事务内绑定原 UID、作废冲突的注册凭证并注销全部普通会话，随后需重新登录。发生冲突时返回 409，不合并账号。响应丢失时须核对会话与绑定状态再决定是否重新发起。
5. 完成前任一端都可以取消。网页向 `POST /account/mini/cancel` 提交 `{challenge_id}`，或小程序向 `POST /auth/mini/link/cancel` 提交 `{proof}`。204 表示该申请已不可用，取消不撤销已经完成的绑定。

两组 8 位代码均由 A–Z 和 2–7 组成。时间采用 Unix 秒。绑定最长 120 秒且不超过原网页会话期限，后续步骤不续期。最终校验失败 5 次、重启、注销、改名或更换验证器都会使申请失效。验证器密钥缺失时禁止降级到邮箱。结果不确定时禁止自动重试写操作。

## 改名

使用 3–32 位英文字母、数字、点、下划线和连字符，首尾为字母或数字，不能连续使用点或选择系统保留名。服务端转小写并添加固定后缀 `@dn7.cn`。

- `GET /account/name` 返回 `{name,revision,year,remaining,next_reset_at,observed_at,suggest_name,protected}`。时间为 UTC 整秒。保护记录为空或 `{name,expires_at,can_restore}`。
- 当 `suggest_name` 为真时，首次进入 WebApp 可改名或跳过。跳过时向 `POST /account/name/dismiss` 发送空 JSON 对象、CSRF 令牌和带引号的版本号。重复跳过不扣次数，也不改变地址归属。
- `PUT /account/name` 需要会话 CSRF 令牌、带引号的版本头 `If-Match` 和请求体 `{current_password,change,expected_year}`。改名、换回均携带确认页展示的北京年度。提交事务时若年度变化，返回 412 `name_year_changed`，不消耗次数，不改名称、保护关系和版本，须重新读取并确认。兼容省略该可选字段的旧客户端，仍按实际提交年度处理。改名提交 `{action:"rename",name}`，若需提前释放更早的旧名，提示用户确认并在 `change.release` 中提交确切旧名。换回提交 `{action:"restore",name}`。
- 北京时间每年 1 月 1 日零点获得一次改名机会，不累积。旧名保护 30 × 24 小时，期间可换回一次。换回后当年不能再改，跨年换回占用新年度机会，不可循环换回。
- 提交前提醒迁移外部绑定。仅当前地址可用于登录，保护期内不转发个人信件，历史邮件和资产随 UID 保留。遇到版本过期、冲突、凭证失效或响应不明，重新读取资料再操作，不得静默确认释放其他名称。

## 原辅助邮箱不可用时换绑

此私有流程需同时启用验证注册和邮箱密钥库。所有接口均要求有效的用户会话，写入时须带 CSRF 令牌。Server 根据当前登录读取 UID 和原验证地址。请求无需提供原邮箱地址、UID 或验证器密钥。

| 操作，路径相对 `/api/v1/account/auxiliary` | 请求体字段 | 结果 |
| --- | --- | --- |
| GET | 无 | 200，返回 `account,observed_at,eligible,pending` |
| POST `/start` | `current_password,authenticator_code,new_email,confirm:true` | 201，返回 `challenge_id,observed_at,expires_at` |
| POST `/request` | `challenge_id,email_code,recovery_code,confirm:true` | 202，返回含申请记录的状态 |
| POST `/review` | 与发起相同，另附原申请的 `request_id` | 201，重新向同一新邮箱发送验证码 |
| POST `/confirm` | `request_id,challenge_id,email_code,confirm:true` | 204，换绑并注销所有普通会话 |
| POST `/cancel` | `request_id,confirm:true` | 204，取消该申请和复核凭证 |

恢复码组已确认且还有未使用的恢复码时，`eligible` 为真。已有申请时无法另开。短期凭证与发起会话绑定，最长五分钟，注销、过期、重启或连续 5 次校验失败后失效。验证码不随接口返回。申请受理时消耗一枚恢复码，取消不返还。新邮箱须在 dn7.cn 及其子域以外，且没有其他账号使用。

`pending` 为空或 `{request_id,created_at,stage,review_at,expires_at}`，使用 Unix 秒。状态接口不返回原邮箱和新邮箱。

- `notifying` 等待投递服务确认已接收给原邮箱的警告，原邮箱无需回复。复核时间为空。24 小时内未收到投递回执，申请失效。
- `waiting` 从回执确认时起等待 72 小时，普通退出保留等待。改密、登录版本变化、账号暂停、改名、小程序绑定、验证器或恢复码换组会作废此次申请。
- `review` 复核窗口为 24 小时，到期时刻即关闭。重新登录后须再次输入同一新邮箱、当前密码和新的验证器动态码，再用新邮箱接收的全新验证码主动确认。短期凭证不能延长复核窗口。过期不会自动换绑。成功后保留 UID、用户名、设备信任和历史邮件，注销全部普通会话，并向新旧邮箱分别发送通知。

写入中断或遇到旧申请、归属冲突时，重新查询状态。即使重新登录，也不自动重提。长等待期在进程内同时校验系统时间和单调时钟。重启后依赖服务端时钟和持久化的时间记录，部署前须验证时钟来源。

## 私有验证适配器

套接字父目录使用规范绝对路径，目录和套接字同一所有者且不给组和其他用户任何权限。每次连接检查对端 UID，适配器也须限制调用方。每次发送一个 JSON 对象后半关闭写端，适配器 3 秒内应答并关闭连接，响应最多 256 字节。

| 操作 | 额外字段 | 应答 |
| --- | --- | --- |
| `send_code` | `to, code, challenge_id, account, expires_at` | 接受投递后仅返回两个字节 `OK` |
| `send_link_code` | `to, code, challenge_id, account, expires_at` | 独立的绑定通知，包含退出提醒，接受后仅返回两个字节 `OK` |
| `send_auxiliary_code` | `to, code, challenge_id, account, purpose, expires_at` | 新邮箱验证码，区分 `request` 和 `review`，接受后返回 `OK` |
| `security_notice` | `delivery_id, to, account, event, occurred_at` | 持久接收后返回 `OK`，跨重试和重启按投递编号去重。事件为 `auxiliary_requested`、`auxiliary_cancelled`、`auxiliary_changed` |
| `verify_mini` | `platform_code` | 核验签发方、应用、时效和单次使用后返回 `{"subject":"应用内稳定标识"}` |

用后清除原始凭证，不记录请求体。运行 `cargo test --frozen --test api enrollment::` 可在临时数据库和内存适配器上验证，无需连接平台或发送邮件。
