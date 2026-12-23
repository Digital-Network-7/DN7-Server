# 浏览器接口

[English](api.md) · **简体中文** · [运行服务](../README.zh-CN.md#启动)

以下路径以 `/api/v1` 为前缀。使用同源 fetch，非空请求体为带字段名的 JSON 对象。单次请求体默认上限为 16 KiB，[主机密钥复核](host-keys.zh-CN.md)上限为 4096 字节。多余字段、重复键及代替对象的位置数组均会被拒绝。响应带有 `Cache-Control: no-store`。不要让令牌进入网址、浏览器持久存储、代理日志或统计系统。

## 账户

| 请求 | 请求体 | 成功响应 |
| --- | --- | --- |
| `POST /auth/register` | `{email,password}` | 201，注册后自动登录 |
| `POST /auth/login` | `{email,password}` | 200，新建登录会话 |
| `GET /auth/me` | 空 | 200，当前登录会话 |
| `POST /auth/logout` | 空 | 204，清除登录 Cookie |

前三个请求均返回 `{user:{id,email,plan},csrf_token}`。邮箱仅支持 ASCII，去除首尾空白后统一转为小写。密码长度为 12–128 个 UTF-8 字节，原样验证。服务器用独立随机盐和 [Argon2id](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) 保存口令验证值，内存 19 MiB、迭代 2 次、并行度 1。最多同时执行两个哈希任务。每 60 秒内，每个规范化邮箱最多尝试 10 次，总计最多 240 次，注册和登录共用计数。未来开放公网注册前还需补充边缘限流。

[限定主机的 Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) `__Host-dn7_session` 使用 `Path=/`、`Secure`、`HttpOnly` 和 `SameSite=Strict`。会话 24 小时过期。注册或登录成功会让当前浏览器的旧会话失效，不影响其他浏览器。登出时先撤销数据库中的当前会话，再清除 Cookie。

写请求必须带与配置完全相符的 `Origin`。除登录和注册外，还需用 `X-CSRF-Token` 发送本次登录的 `csrf_token`。令牌只保留在内存中，刷新网页后通过 `GET /auth/me` 恢复。同一会话期间令牌保持稳定，切换账户后禁止自动重放上个账户的请求。参见 [OWASP CSRF 防护指南](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)。

## 资产

`/identities` 与 `/devices` 均要求登录。创建和完整替换使用以下请求体。

```json
{
  "name": "Operations",
  "username": "operator",
  "kind": "private_key"
}
```

```json
{
  "name": "Gateway",
  "host": "gateway.example.invalid",
  "port": 22,
  "group": "Operations",
  "tags": ["linux", "edge"],
  "identity_id": null
}
```

- 名称 1–80 个字符，SSH 用户名 1–64 个字符且不含空白。`kind` 为 `password` 或 `private_key`，只描述登录类型。接口不接收身份凭据。
- 主机字段允许 ASCII 域名、IPv4 地址或不带方括号的 IPv6 地址，端口为 1–65535 之间的整数。保存地址不授予连接目标主机的权限。
- `group` 最多 64 个字符，未分组时传 `""`。`tags` 最多 16 项，每项 1–32 个字符，去除首尾空白后按首次出现顺序去重。
- 设备只能关联同一账户的身份，传 `null` 即可解除关联。删除身份前须先解除其所有设备关联。

| 方法和路径 | 结果 |
| --- | --- |
| `GET /devices` | 200 和 `{items,next_cursor}`。每页最多 100 条，按 UUID 升序。游标非空时将 `?after=<cursor>` 加到下一次请求。 |
| `POST /devices` | 201 和保存的记录，包含强 ETag。 |
| `GET /devices/{id}` | 200 和记录及 ETag。访问其他账户的记录返回 404。 |
| `PUT /devices/{id}` | 200 和更新后的记录及新 ETag。 |
| `DELETE /devices/{id}` | 204。 |

将 `devices` 替换为 `identities` 即可对身份执行相同操作。响应会增加 `id` 和从 1 开始的数值型 `version`，提交时省略这两个字段。PUT 和 DELETE 需要提供当前标签，例如 `If-Match: "1"`。收到 412 后重新加载，在解决冲突后再提交。分页游标不保证跨请求的快照一致性。

## 个人快捷指令

`/snippets` 沿用资产接口的五种操作、账户隔离、分页与 ETag。每个账户最多保存 500 条快捷指令。只有新增时可能收到 HTTP 409 与 `snippet_limit`。达到上限后仍可编辑和删除已有记录。

```json
{
  "name": "Working directory",
  "command": "pwd"
}
```

名称去除首尾空白后为 1 至 80 个 Unicode 字符。指令限单行，最多 2,048 个 UTF-8 字节，必须包含非空白字符。服务端原样保留空格和拼写。两个字段均拒绝 Unicode 控制字符与格式字符、行或段落分隔符、默认可忽略码点。

Server 以可读文本存储这些账户数据。请勿在快捷指令、日志或统计系统中保存密码、密钥或令牌。保存和读取不会执行指令或展开变量，也没有执行接口。客户端必须允许用户在发送到终端之前核对完整文本与目标。

## 错误

参数错误返回 `{"error":{"code":"invalid_input"}}`。超时或代理错误时可能没有 JSON 响应。写入结果未知时先核对现状。

| HTTP 状态 | 错误码 |
| --- | --- |
| 400 | `invalid_input` |
| 401 | `unauthorized`, `invalid_credentials` |
| 403 | `origin_denied`, `csrf_invalid` |
| 404, 405 | `not_found`, `method_not_allowed` |
| 409 | `email_taken`, `invalid_identity`, `identity_in_use`, `snippet_limit` |
| 412, 428 | `version_conflict`, `precondition_required` |
| 413, 415 | `payload_too_large`, `unsupported_media_type` |
| 429, 503 | `rate_limited`, `unavailable` |

[接口测试](../tests/api.rs)覆盖账户隔离及并发编辑。[进程重启测试](../tests/process.rs)使用独立进程与临时数据。

终端授权沿用相同的账户 Cookie 和 CSRF 校验，另需遵循[终端接口](terminals.zh-CN.md)中的操作键及版本检查。

[Agent 配对与状态](agents.zh-CN.md)沿用同一套浏览器登录。只有发起预览的那次登录可以确认该配对。

`GET /api/v1/account/membership` 返回当前[个人权益、套餐和 UTC 账期](membership.zh-CN.md)。注册、登录和登录状态查询通过 `user.plan` 返回有效档位。

`GET /api/v1/account/usage` 使用可选的 `limit` 参数返回[逐月用量历史](membership.zh-CN.md#用量历史)，范围 1 至 12，默认六个 UTC 自然月。只读当前登录账户的记录。
