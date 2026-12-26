# 个人收件箱

[English](mail.md) · **简体中文** · [返回 Server](../README.zh-CN.md)

Server 仓库统一负责账户授权、邮箱开通、收信、存储、检索和邮件状态。WebApp 使用认证接口访问。当前只通过**本机私有套接字**接收结构化测试邮件。未修改 DNS，公网收信、外发、注册和附件下载保持关闭。

## 隔离联调

使用[验证注册适配器](enrollment.zh-CN.md)，在 `--signup-socket` 之外指定 `--mail-dir /绝对路径/私有目录`。正式 WebApp API 不接受此配置。目录应与数据库目录完全分离，由服务用户持有，权限设为 `0700`。在新建的 `mail.key` 中保存 96 字节独立随机二进制数据，权限设为 `0600`。服务校验已登记的密钥，密钥不符时拒绝启动。请独立保护和备份密钥，勿覆盖原文件排除启动故障。

进程创建权限为 `0600` 的 `inbound.sock` 并检查对端 UID。若路径已存在则拒绝启动，排查残留文件前需先确认没有其他进程使用它。服务用户具备入站投递权限，Server 可以读取邮件。发件人、主题、地址、附件元数据和检索数据在私有数据库中可读。验证器种子与邮件正文、隔离附件分别使用不同密钥加密。邮箱与 SSH 凭据无关。

## 开通与确认

路径相对 `/api/v1`，采用[会话与 CSRF 校验](api.zh-CN.md)，时间为 UTC 整秒。改名不会改变永久 UID。

| 请求 | 请求体 | 结果 |
| --- | --- | --- |
| GET `/account/protection` | 空 | 验证器、恢复码确认与剩余数量、观察时间、本端解锁截止时间 |
| POST `/account/protection/setup` | `{current_password}` | 绑定申请和 Base32 密钥 |
| POST `/account/protection/enroll` | `{challenge_id,code}` | 绑定验证器，仅交付一次恢复码 |
| POST `/account/recovery/confirm` | `{batch_id,confirmation}` | 确认已保存，排队开通并解锁本端 |
| POST `/account/recovery/replace` | `{current_password,code}` | 旧组和所有邮箱解锁权限立即失效，交付新组 |
| POST `/account/protection/unlock` | `{code}` | 仅解锁当前会话 |
| POST `/account/protection/lock` | 空 | 锁定此会话的收件箱并取消尚未确认的移除操作 |

[TOTP 验证器](https://www.rfc-editor.org/rfc/rfc6238.html)使用六位数字、SHA-1 和 30 秒周期。允许前后各一个周期的时钟偏差，已用周期不能重复验证。绑定申请和恢复码确认各限 10 分钟，最多错误 5 次。每组 10 枚恢复码，另附确认串、批次号和截止时间。请离线保存。Server 仅存验证标签。交付结果不明时，重新验证并换组。外部辅助邮箱独立于 DN7 收件箱，不能使用本人的 DN7 邮箱找回账号。

当前登录的二次验证记录最多保留 10 分钟，且不超过登录有效期。它不能单独访问邮箱。每次操作都复核当前会话、恢复码确认状态及权限，单次授权不超过 60 秒。其他登录需分别解锁。未完成确认、会话撤销或解锁过期时均不能读信。

## 本机收信与管理

登录退出后仍可投递。每次连接发送一个 UTF-8 JSON 对象，半关闭写端后读取应答至 EOF。每封信使用新的 UUIDv4 投递编号，重试须沿用相同编号和内容。

1. 以当前地址发送 `{operation:"resolve",delivery_id,recipient}`。成功返回 `{status:"ready",lease,expires_at}`，锁定目标 UID 和地址归属版本。从发起请求前计时，取最早期限。重查相同编号只能更新原归属的许可。
2. 发送 `{operation:"deliver",delivery_id,lease,message:{sender,subject,text,attachments}}`。附件字段为 `{filename,base64}`。已投递的同一内容自动去重。归属变化、地址未知或内容冲突时禁止改投。许可过期或应答丢失时先核对原编号。禁止记录邮件正文和许可。

单封测试上限 10 MB，计入解码后的附件与标签。Free、Pro、Ultra 暂按 100 MB、1 GB、10 GB 验证。容量不足时暂拒新信，既有邮件保留。附件最多 32 个，文件名不得包含路径。附件内容隔离存储，仅显示名称、大小和隔离状态。正文只可按纯文本显示，禁用 HTML 和远程资源加载。

| 请求 | 作用 |
| --- | --- |
| GET `/mail` | 开通状态、地址版本、收件箱未读数、已用空间和容量 |
| POST `/mail/search` | `{folder,query?,since?,until?,after?}`，按发件人或主题转小写后字面匹配，希腊字母 σ 和词尾 ς 等同，日期含起点不含终点，每页 25 封 |
| GET `/mail/messages/{id}` | 摘要、附件信息、首段 UTF-8 纯文本 |
| POST `/mail/messages/{id}/text` | `{revision,part}`，后续各段最多 64 KiB |
| PUT `/mail/messages/{id}` | `If-Match` 携带带引号的版本号。操作 `read` 和 `star` 需要布尔值 `value`，其他操作为 `inbox`、`archive`、`spam`、`trash`、`restore` |

检索支持四个文件夹，以及收件箱和归档中的全部、未读、星标视图。恢复时返回移入回收站前所在的文件夹。名称重新分配后，历史信件和待投递记录保留原归属。

## 删除与开放限制

仅回收站内的邮件可申请永久移除。向 `POST /mail/messages/{id}/removal` 提交新的 `operation_id`、`current_password` 和新的动态码 `code`。再次确认后向 `POST /mail/removals/{operation_id}` 提交 `{message_id}`。两步均须通过 `If-Match` 指定邮件版本。提交前撤权或版本变化会阻止提交。响应不明时只用 GET 核对原操作，不发起第二次删除。提交后用户无法再访问，底层数据仍保留并计入用量，实际销毁等待单独批准。

运行 `cargo test --frozen --test api enrollment::` 进行本机验收。公网 SMTP、MX、独立归属副本、真实服务商、防滥用、备份恢复和正式配额仍须单独验收。后续保留撰写、回复、转发、附件收发、自定义文件夹、规则、别名、IMAP 和 SMTP 提交能力。

## 后台任务恢复

邮箱开通和授权维护各自只等待一个写队列名额。在各自的五秒期限内，只有首次开启事务前遇到 SQLite 写锁繁忙才会重试。普通接口在队列满时仍立即拒绝，数据库繁忙时仍会隔离内存中的临时授权。写线程退出、事务执行或提交失败、表结构异常、超过期限均停止服务。重新启动后从持久化队列读取待开通邮箱，并重新核对现有地址归属。
