# 本机 Agent 待命

[English](routes.md) · **简体中文** · [Agent 配对](agents.zh-CN.md) · [Route V1](https://github.com/Digital-Network-7/DN7-Core/blob/da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e/contracts/route/v1/README.zh-CN.md)

Server 可以核对已配对的 Agent 是否到达获准的本机 Relay。确认后的待命连接只承载存活检查，不授予 SSH 连接、端口转发、文件操作或数据转发权限。Agent 的普通在线状态独立于 Relay 的可用性。

## 设备绑定与节点退役

先在已注册的控制连接上使用[绑定计划 V1](https://github.com/Digital-Network-7/DN7-Core/blob/ecad31ce306ed0b47df240f4540959d06b6646f2a6e19fc35747881f3409808e/contracts/placement/v1/README.zh-CN.md) 查询，再申请路由。Server 会核对当前安装凭据对应的设备、启动和控制标识，并按请求 ID 返回带 Server 时间的计划。安装位未获准、Relay 离线或预算关闭时返回空绑定。实际分配时仍会重新核验，旧客户端也受同一规则约束。

在 Server 的 `routes.json` 中可选填 UTC 正整数秒 `expires_at`。新节点未设置退役时间时省略该字段。已保存的退役时间只能提前，恢复旧配置不能延长有效期。确认退役后不再接纳同一 Relay ID，替代节点使用新 ID。设备重装即使保留设备 ID，新的安装凭据也须独立授权。

迁移 0020 记录逻辑设备 ID、单调递增的绑定版本、节点标识和退役时间。重复读取或重启不消耗版本，凭据和租约代次遵循单独的 Route V1。控制连接、票据和续期最长只到节点退役时刻。没有接替节点时，最后 48 小时处于告警窗口，到期停止待命。注册与心跳独立运行。

## 同区待命切换

独立待命环境中，主配置的 `region` 设为 `mainland` 或 `overseas`，`alternates` 数组列出其他获准 Relay 的 UUID。各节点使用以自身 UUID 命名的私有子目录，分别提供下表中的五个文件、匹配的 `relay_id` 和明确分区。密钥、监听地址、待命地址、实例 ID 和对端 ID 必须独立。同一安装位只能获准进入一个分区，已记录的节点分区在重启后保留。运维指定的节点分区不能证明 Agent 的私网出口位置。

多节点待命要求客户端支持绑定计划。每个监听独立认证 Relay，故障或重连只撤销该节点对应连接代次的授权。设备首次选点后保持绑定。大陆配置将北京设为主节点，其他节点须有可比较且更低的时延才能在首次选点时优先。运维可在授权对端中提供 `path`，包含 `rtt_us`、`observed_ms`、`valid_until_ms`。各节点需采用相同测量方法，样本最长有效五分钟。未知或过期的数据不提供低延迟优势。

接替节点必须已连接、获准且比原节点更晚退役。到期前 48 小时，Agent 主动查询计划并连接接替节点。Server 重新核对当前控制连接和已下发的绑定版本。只有挑战确认成功，才在同一事务中保存新绑定和路由状态。中断的证明不能改变当前绑定，重启后保留已确认的切换结果。切换前节点断线可暂停新授权，紧急故障转移仍待实现。

当前多节点只开放**待命验证**。终端、文件、计量和单物理节点预算仍按单节点处理，Server 拒绝与多节点待命混合配置。待命连接不承载终端、文件或私网流量。运行 `cargo test --frozen --test api agent::routes` 验证切换、回滚、分区与权限隔离。

## 配置三端

先完成[本机 Agent 配置](agents.zh-CN.md)。省略 `--routes-dir` 时维持原 Agent V1 解码流程。开启待命还需要 `--agent-dir`。每种角色使用仓库外独立的 `0700` 目录。Server 在自己的待命目录中读取以下文件。

| 文件 | 内容 |
| --- | --- |
| `control-ca.der` | Relay 控制连接专用 CA |
| `control.der` 与 `control.key` | 带 ServerAuth 和监听 IP SAN 的 Server 叶证书，以及权限为 `0600` 的 PKCS#8 DER 私钥 |
| `instance.der` | 获准 Relay 实例的确切 ClientAuth 叶证书 |
| `routes.json` | 本机端点、UUIDv4 标识与批准的一对一安装映射 |

Agent 注册、Relay 控制和待命分别预配独立的信任根、密钥对和端点。Relay 端登记待命客户端证书与对应的 `peer_id`，Server 仅持有引用。签发私钥及其他角色的私钥不应放入运行目录。即使多个角色共用逻辑 Relay ID，也要为待命实例分配独立的新 ID。所有获准的安装都必须已在 `agent.json` 中列出。

```json
{
  "control": "127.0.0.1:18446",
  "standby": "127.0.0.1:17446",
  "relay_id": "7bb9f7c1-6032-4947-9ed7-000000000101",
  "instance_id": "7bb9f7c1-6032-4947-9ed7-000000000102",
  "peers": [
    {
      "installation_id": "7bb9f7c1-6032-4947-9ed7-000000000015",
      "peer_id": "7bb9f7c1-6032-4947-9ed7-000000000104"
    }
  ]
}
```

```sh
cargo run --frozen -- --data-dir .local \
  --agent-dir /path/to/private/server \
  --routes-dir /path/to/private/server-routes
```

Relay 在 `/relay/v1/routes` 认证。下发的待命地址使用 WSS、回环 IP 字面量、明确端口和精确的 `/agent/v1/standby` 路径。HTTP/1.1 升级不得携带浏览器凭据、Origin、扩展、子协议或查询参数。控制消息仅允许不超过 16 KiB 的 UTF-8 文本。Relay 控制连接应在 30 秒空闲期限内主动发送 ping。禁止记录票据、挑战或原始帧。

## 浏览器状态

使用当前[同源登录](api.zh-CN.md#账户)请求 `GET /api/v1/agent/routes`。成功时返回 HTTP 200，列出当前账户尚未撤销的绑定。

```json
{
  "items": [
    {
      "device_id": "7bb9f7c1-6032-4947-9ed7-000000000010",
      "agent_id": "7bb9f7c1-6032-4947-9ed7-000000000011",
      "ready": true
    }
  ]
}
```

用两个标识共同匹配 `GET /api/v1/agent/devices` 的记录。只有在线信息和匹配的待命信息都有效时才显示已待命。离线、缺失、获取失败或过期一律视作不可用。未开启待命时，已有绑定均返回 `ready: false`。替换安装只会沿用设备 ID。操作后应同步刷新两个视图，登录切换时清空旧快照。浏览器无法选择 Relay 或兑换票据。

## 授权与异常处理

1. Agent 每次启动都先向 Server 注册，再通过已认证的原控制连接申请分配。Server 核对当前在线绑定、账户、运维映射和 Relay 控制连接代次。同一安装同时最多保留一项待命分配。拒绝时通知 Agent 等待五秒。
2. 唯一的 SQLite 写入进程先提交新路由 ID 和该安装严格递增的 64 位无符号代次。Relay 核验待命对端后，只能兑换一次十秒有效的匹配票据。Agent 必须在原注册连接上确认随后生成的十秒挑战，Server 才会报告待命就绪。
3. 两侧独立续租，租期各自最长 60 秒，序号各自从 1 开始。续租无法延长另一侧的期限，也不能替代 Agent 心跳。Server 同时约束两端证书期限、单调计时和 UTC 时间范围。尚未开始写入的成功回复失效时，仅拒绝该项请求。写入中途失效则关闭连接。
4. 断连、替换、到期、所有者撤销和账户暂停均会终止受影响的待命。主动释放或丢失通知也会停止对应代次。新 Relay 控制连接会终止上一代全部分配。重启后所有路由关闭，保留各安装最后签发的代次。事务失败将关闭活动授权。持久化记录不含票据、挑战或可恢复凭据。

完成 [Core 准备步骤](../README.zh-CN.md#启动)后，运行 `cargo test --frozen routes` 验证身份隔离、重放、过期、回滚、重连和阻塞写入。测试端点均在本机。
