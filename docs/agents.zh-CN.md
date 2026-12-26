# 本机联调中的 Agent 控制

[English](agents.md) · **简体中文** · [浏览器接口](api.zh-CN.md) · [Agent V1 与样例](https://github.com/Digital-Network-7/DN7-Core/blob/b3310a670f03ea0d3e3880190c32f097838a3177526867d751cb9a85af41bfd3/contracts/agent/v1/README.zh-CN.md)

请使用测试账户和测试设备。注册后，所有者可以查看在线状态和可选的主机指标。SSH 主机记录、Relay 路由、终端授权和计费分别管理。本阶段使用预配的本机证书。可选的[待命接口](routes.zh-CN.md)可验证本机分配结果。远程注册、凭据签发和数据传输仍需独立开发。

## 运维设置

Agent 控制默认关闭。请在仓库外使用权限为 `0700` 的独立目录。浏览器、Server、Relay 和 Agent 的敏感内容应分别存放。每个安装槽位使用全新的规范 UUIDv4，一个监听器支持 1 至 128 个独立槽位。下面是 `agent.json` 样例。

```json
{
  "listen": "127.0.0.1:18444",
  "installations": ["7bb9f7c1-6032-4947-9ed7-000000000015"]
}
```

| 文件 | 用途 |
| --- | --- |
| `agent-ca.der` | Agent 客户端专用信任根 |
| `server.der`、`server.key` | SAN 包含回环 IP 的服务端证书，以及对应的 PKCS#8 DER 私钥，私钥权限为 `0600` |
| `<slot>.enrollment.der` | 配对通道使用的客户端公开叶证书 |
| `<slot>.control.der` | 控制通道使用的客户端公开叶证书 |

每个角色、安装槽位和监听器分别使用独立密钥。Relay 和 Agent 使用不同的信任根。只有 Agent 持有两把客户端私钥。签发端私钥不得放在任何运行目录中。先执行[准备步骤](../README.zh-CN.md#启动)，再指定专用目录启动 Server。

```sh
cargo run --frozen -- --data-dir .local --agent-dir /path/to/private/server
```

两个入口均使用双向 TLS，WebSocket 必须向配置的回环地址和端口发起精确的 HTTP/1.1 升级请求。配对和控制分别使用 `/agent/v1/enrollment` 与 `/agent/v1/control`，客户端叶证书必须与通道匹配。请勿携带浏览器凭据、Origin、查询参数、扩展或子协议。握手和首个请求各限 5 秒。UTF-8 文本报文最多 16 KiB，分片合并后仍须满足该上限。

## 浏览器接口

以下路径相对于 `/api/v1/agent`。使用[同源登录](api.zh-CN.md#账户)，POST 携带 CSRF 请求头。请求和响应使用完整的 [Agent V1 所有者消息](https://github.com/Digital-Network-7/DN7-Core/blob/b3310a670f03ea0d3e3880190c32f097838a3177526867d751cb9a85af41bfd3/contracts/agent/v1/README.zh-CN.md)，每次使用新的请求 ID 并核对响应类型。禁止记录配对码、预览 ID 和消息体。

| 请求 | 行为 |
| --- | --- |
| `GET /devices` | 返回 `enabled` 与 `items`。当前账户每个有效安装包含 `device_id`、`agent_id`、`device_name`、`online` 及可选的 `metrics`。 |
| `GET /routes` | 返回当前账户已有绑定的[待命状态](routes.zh-CN.md#浏览器状态)。 |
| `POST /pairing/preview` | 以 `pairing.preview` 发送八位数字字符串。替换安装时，用 `replace` 指明当前设备和安装的两个完整 ID。 |
| `POST /pairing/confirm` | 以 `pairing.confirm` 发送已核对的配对和预览 ID，以及 `confirm: true`。挑战只能由发起预览的登录使用一次。 |
| `POST /revoke` | 以 `agent.revoke` 发送准确的 `device_id` 与 `agent_id`。关闭 Agent 监听器后仍可撤销。 |

设备发送 `pairing.start` 后保持配对连接。配对码最长有效 5 分钟，预览最长有效 90 秒。每分钟每个账户最多查询 8 次，全部账户合计 120 次。请核对两端展示的完整配对 ID 和设备名。替换前还要展示原安装信息，并要求用户明确确认。

成功返回 HTTP 200。拒绝、冲突和频率限制以 `owner.error` 返回，对应 403、409 和 429。繁忙时遵守 `retry_after_ms`。消息格式或入口不匹配、登录失败、CSRF 失败和服务不可用沿用[通用 HTTP 错误格式](api.zh-CN.md)。如果确认途中断线，请先刷新列表核实结果。

## 一致性与恢复

- 确认、替换和撤销在授权事务中执行。提交后才发送 `pairing.bound` 和 `agent.revoked`。替换保留逻辑设备 ID，重新生成 Agent ID。退役的槽位和两把密钥均无法重新注册。
- 每次启动或重连，均在新控制通道发送 `agent.register`。成功注册使原控制连接失效。只有当前连接上递增的新心跳才能延长在线状态。断开或错过三个 30 秒周期后立即离线。Server 还会通过系统时间和单调时钟限制客户端、服务端及 CA 证书的有效期限。重启会清空在线状态和实时指标。
- 持久化绑定记录、凭据指纹、内部登录代次和限频计数。配对码和预览仅保留在内存中。历史采样需要另行授权。如果设备未收到已提交的绑定通知，请撤销遗留安装并重新预配全新槽位。生产环境的自动恢复仍待实现。

## 历史与告警

所有者通过 `GET /monitoring/{agent_id}` 查询当前安装，使用安装 ID。访问不存在、已撤销或他人名下的安装均返回 404。响应含设备与安装 ID、策略版本、采样能力、在线状态、最近记录的心跳与采样时间、历史和告警。时间为 Server 的 Unix 秒，空值表示缺少读数。

默认关闭历史记录。首次启用前，先在本机 Agent 开启采样并连接，再由所有者通过 Server 确认。向 `PUT /monitoring/{agent_id}` 提交普通 JSON，附会话 CSRF 头和带双引号的 `If-Match` 版本。初始版本为 1。旧版本返回 412，首次启用时设备离线或未声明采样能力返回 409。

```json
{"enabled":true,"cpu_percent":90,"memory_percent":90,"disk_percent":90,"confirm":true}
```

- 阈值为 1 到 100 的整数百分比。连续三次达到或超过阈值时触发告警，连续两次低于阈值时恢复。缺失值或重连会中断连续计数。修改规则后，既有资源告警记为规则变更。
- 连续 90 秒没有记录到心跳时触发离线告警。仍有心跳但缺少采样时单独报告数据中断。实时状态可提前显示离线。断线期间不会把资源异常误报为恢复。
- `period=hour|day|week` 分别返回 60 个一分钟、96 个十五分钟、168 个一小时的时间段，截止到查询时刻。使用率以基点、速率以比特每秒为单位，按有效样本均值向下取整，缺失留空。字节与速率用十进制字符串表示。累计流量仅包括所选时间范围内同一连接连续可比的 20–60 秒区间，`traffic.seconds` 给出有效覆盖时间。主机流量、套餐使用量和 Relay 出站账单分别统计。
- 每页返回当前告警和最多 20 条已结束告警。将 `alerts.next` 作为 `before` 读取更早记录，编号仅在同一安装内有效。PUT 返回最近一小时首页。写入结果不明时先重新查询。
- 关闭后停止记录并结束告警，原有采样和已结束告警保留至七天到期，数据库分批清理。重复提交相同的关闭设置不改变版本。保持关闭且修改阈值时返回 409。撤销后立即不可访问。替换安装须重新授权。数据仅来自已认证的 Agent，不经 SSH 补采。本阶段未开启外部通知和生产环境监控。

运行 `cargo test --frozen --test api -- agent::` 执行[本机双向 TLS、恢复和回滚测试](../tests/agent/mod.rs)。
