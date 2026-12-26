# 私有运维管理接口

[English](admin.md) · **简体中文** · [Server](../README.zh-CN.md) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin)

管理接口默认关闭。普通用户包括 Ultra 用户均不拥有管理员权限。管理请求只走专用回环监听器。请在可信的本机联调，切勿对外开放此上游接口。

## 预配与启动

1. 停止当前服务并执行[初始准备](../README.zh-CN.md#启动)。每个管理员单独离线创建。请通过私有管道或仓库外受保护的标准输入文件提供独立的 16 至 128 字节密码。避免通过命令参数、环境变量、终端明文和日志传入。首次启动至少需要一名 administrator。管理员名称长度 3 至 32 位，以小写 ASCII 字母开头，可包含小写字母、数字、句点、下划线或连字符。

```sh
cargo build --frozen
target/debug/dn7-server provision-admin --data-dir .local --username lead --role administrator < /path/to/private-password-input
```

2. 在仓库外创建权限为 `0700` 的专用目录，将精确的管理来源和回环监听地址写入 `admin.json`。管理端必须使用与用户端主机分开的 HTTPS 域名。没有有效的 administrator 时将拒绝启动管理监听器。

```json
{
  "listen": "127.0.0.1:18701",
  "origin": "https://admin.localhost:5174"
}
```

3. 分别启动 Server 和[独立的本机 HTTPS 代理](https://github.com/Digital-Network-7/DN7-Admin)。仅允许管理端代理把 `/admin/v1/` 转发到管理监听器。保留原始 Host 和 Origin，关闭请求体和 Cookie 日志，禁止跨来源请求。

```sh
target/debug/dn7-server --data-dir .local --admin-dir /path/to/private/admin
```

## 权限

| 角色 | 权限 |
| --- | --- |
| `observer` | 账户统计、Relay 控制连接与终端数、Agent 数量、[节点额度](node-budget.zh-CN.md) |
| `support` | 概览、脱敏账户列表、暂停与恢复账户 |
| `auditor` | 概览、审计日志 |
| `administrator` | 全部视图、账户操作以及变更其他管理员的权限 |

管理员使用独立的 `__Host-dn7_admin` Cookie。30 分钟到期，15 分钟无操作、发生权限变更或进程重启也会失效。每次请求都重新核对管理员权限版本。每分钟每个名称最多尝试登录 8 次，全局合计 60 次。

## HTTP 约定

下列路径均相对于 `/admin/v1`。UTF-8 JSON 正文上限为 16 KiB。登录要求配置的精确 Origin，其他写操作还需携带该管理员会话的 `X-CSRF-Token`。错误沿用[通用错误格式](api.zh-CN.md#错误)，权限不足返回 403 `forbidden`，状态冲突 409，版本过期 412，缺少条件头 428。

| 请求 | 成功结果 |
| --- | --- |
| `POST /auth/login` 携带 `username` 和 `password` | 200，返回 `operator`、`csrf_token` 和 Unix 秒格式的 `expires_at` |
| `GET /auth/me`、`POST /auth/logout` | 当前登录信息，退出成功后返回 204 |
| `GET /overview` | 查询时的统计数量和控制连接状态 |
| `GET /overview/placements` | Relay 在线数、待命就绪数、设备绑定状态与最近一次计划切换时间 |
| `GET /overview/networks` | 私网分区资格统计与通知回执数量 |
| `GET /node-budget`、`PUT /node-budget/snapshot`、`PUT /node-budget/mode` | [供应商流量停用线和节点控制](node-budget.zh-CN.md)，仅管理员可写 |
| `GET /accounts`、`GET /operators`、`GET /audit` | `items` 最多 40 条，`next_cursor` 为后续游标或 null。用户与管理员使用 `after`，审计序号倒序使用 `before`。 |
| `PUT /accounts/{id}/state` | 204，发送布尔值 `suspended`。 |
| `PUT /operators/{id}/access` | 204，发送 `role` 和布尔值 `enabled`。 |

账户状态和管理员权限的 PUT 均需把列表中的版本加双引号放入 `If-Match`，并发送 `confirm: true` 和取值为 `review`、`security` 或 `request` 的 `reason`。操作者不能修改自己的角色或停用自己。操作中断后请先刷新确认结果。

**暂停账户会结束其全部浏览器登录、撤销终端和文件访问并永久退役当前 Agent 绑定。** 恢复后保留已保存的主机，用户需要重新登录并重新配对新安装。旧设备凭据继续失效。

在私有管理来源向 `GET /overview` 发送请求头 `X-DN7-Overview-Services: 1` 可查询分角色状态。私有反向代理应透传此请求头。省略请求头时保持原版响应。旧服务或过滤请求头的代理可能返回原版格式，此时扩展状态未知。所有响应沿用相同的管理员权限校验和 `no-store` 策略。

同时透传上述请求头与 `X-DN7-Overview-Health: 1` 可查询 `health`。每个请求头只允许出现一次，值必须为 `1`。缺少任一项时沿用相应的旧格式，不返回 `health`，缺失的观测值应视为未知。

- `terminal_admission` 和 `file_admission` 在对应控制连接断开时为 null。已连接但未协商上报时为 `legacy`，近期允许接单为 `ready`，满 15 秒未刷新为 `stale`，停止接单为 `stopped`，需重新认证连接才可恢复。实际接单还需满足权限、容量和额度要求。
- `agent_history` 与 `metering_dates` 分别表示历史写入和计量日期归属的时间校验，取值为 `active` 或 `paused`。未配置计量时后者为 `disabled`。暂停时请核对 Server 的 UTC 时间和时钟同步，已确认的字节仍然计入用量。这两项不表示备份是否及时或 Agent 是否在采样。

`relay` 表示终端控制连接。扩展字段 `file_relay` 单独报告文件控制服务的 `configured` 和 `connected`，连接状态不能替代业务准入判断。`agents.configured` 表示有可用的控制凭据，`online` 统计仍有效的已认证控制连接。扩展字段 `agents.pairing_available` 要求至少有一个从未使用、未在配对中的安装位，同时具备有效控制与登记凭据。该值反映查询时能否发起新配对。已有配对确认与控制连接分别遵守各自的有效期。

账户和权限变更与对应审计记录在同一事务中提交。日志包含服务端时间、操作者和对象 ID、操作、结果及有限的变更信息，不记录凭据、邮箱、主机、文件名或终端内容。数据库拒绝直接修改或删除审计行。仍需独立保护数据目录，防范本地特权写入。外部审计留存、多因素认证、供应商自动对账、支付处理、订单和流量计费留待后续实现。

运行 `cargo test --frozen` 验证[管理员隔离和回滚](../tests/admin/mod.rs)、[独立进程启动](../tests/process.rs)、[终端撤销](../tests/terminal/mod.rs)及 [Agent 退役](../tests/agent/mod.rs)。

仅系统管理员可以[查询及变更个人会员](membership.zh-CN.md)。每次操作须核对独立的权益版本，并明确原因、确认和幂等键。

### 待命统计

每个未撤销、账户未暂停的安装位只计入一种状态。未分配表示没有持久化绑定，未设退役时间表示当前绑定没有到期安排。已计划和待确认都需要已有获准且在线的接替节点，分别处于切换点前后。缺少接替节点表示原节点有退役时间且当前无可用的已下发替代方案。当前节点到期后优先计入已退役。确认退役后，即使系统时钟回拨、服务重启或旧监听配置移除，仍按已退役统计。就绪数另外统计已完成双侧确认的在线待命连接。统计不含联系方式、设备名、安装标识、节点地址或会话内容。所有概览均需私有管理会话，成功的概览读取不追加审计事件。
