# 私网配置

[English](networks.md) · [Server](../README.zh-CN.md)

同源联调接口保存私网配置和设备申请，可通知独立授权的本地 Relay。托管 WebApp 接口尚未开放这些路由。控制器与 HTTP 服务要同时运行，这样用户离线后也能按时处理会员到期。独立程序会自动启动控制器。

## 用户接口

使用浏览器会话并校验来源。所有写操作还需 CSRF 请求头和带双引号的 `If-Match`，后者使用**整个清单**的版本号。下表四种操作成功时返回 200 和最新完整清单。收到 412 或写入结果不确定时，先重新获取清单再让用户决定是否重试。

| 方法和路径 | 请求内容或作用 |
| --- | --- |
| GET `/api/v1/networks` | 按创建顺序获取清单 |
| POST `/api/v1/networks` | `{"name":"家庭","region":"mainland"}`，境外使用 `overseas`。名称去除首尾空白后为 1 至 48 个字符，同账户忽略大小写查重 |
| PUT `/api/v1/networks/order` | `{"network_ids":["<uuid>"]}`，按优先顺序提交本人的部分或全部私网 ID，空数组恢复默认顺序 |
| DELETE `/api/v1/networks/{id}` | 删除配置并保留待撤销记录 |

清单包含 `revision`、`plan`、`limit`、`remaining`、`ends_at`、`observed_at`、`notice_days`、`items` 和 `forwarding`。时间为 UTC 秒。每项包含 `id`、`name`、固定的 `region`、`created_at`、独立的 `revision`、从 1 开始的 `keep_rank`、`state` 和 `on_expiry`。无到期时间、次序、预测或提醒时传 JSON null。

Free 可保留一个中国大陆私网。Pro 和 Ultra 在两区合计可用两个和五个私网。先排除不合规分区，再按指定顺序保留，未指定的按创建时间补足。冻结配置可见且不占名额。修改顺序可能立即替换保留对象。设备数不参与额度计算。套餐不支持该区域返回 403 `network_region`。额度不足、名称重复分别返回 409 `network_limit`、`network_name_taken`。

## 到期与隔离

同一策略计算当前可用配置及回到 Free 后的结果。若有可用配置会被冻结，服务在到期前 7、3、1 天记录提醒。错过多个时点时只记录最近一档。时钟回拨不删除已发记录，接口只显示截至当前快照已经发出且符合剩余时长的提醒。连续降级时，境外配置冻结可能释放名额，让当前超额冻结的大陆配置到期后解除冻结。预测覆盖每条配置。续费后旧提醒自动失效。到期、暂停账户、调整配置状态与更新待通知的 Relay 版本在同一事务完成。时钟回退不会恢复已到期权益。单个私网变更只更新对应的通知。

独立管理监听的 `GET /admin/v1/overview/networks` 使用概览权限，按分区分别统计可用、两种冻结原因和账户暂停，分类互斥。回执只展示汇总数，删除网络后的未确认撤销也计入。接口不返回名称、账户标识、地址或设备资料。

`eligible` 表示已获得方案名额。`forwarding` 当前固定为 false。此清单不能证明已接入设备、获得转发权限或收到真实 Relay 回执。转发仍需独立区域核验、对端公钥验证及经过认证的加密通道。无线路时不会切到 SSH 或跨区连接。

## 设备申请与节点回执

同一浏览器会话使用 `/api/v1/networks/{id}/requests`。服务校验请求来源和私网归属。更换安装凭据后，新安装不会继承原申请。

- GET 返回 `network_id`、清单版本 `revision`、`forwarding: false`、`items` 和 `next`。各项含 `device_id`、`agent_id`、`device_name`、`requested_at` 和 `delivery`。按 Agent ID 升序，每页最多 64 条。用 `?after=<next>` 继续，到 null 结束。读取期间清单版本变化时从头刷新。分页大小不限制成员数。
- `GET /api/v1/networks/{id}/requests/candidates` 返回 `network_id`、`revision`、`forwarding: false` 和按 Agent ID 升序排列的 `items`。每项仅含 `device_id` 和 `agent_id`。只核对当前用户在线且尚未向此私网提交申请的安装，查询受 128 个在线连接的上限约束。冻结时结果为空。跨页选设备时需与当前待命证明取交集，仍由写入接口逐项核验。旧服务不支持此查询时保留撤回入口，避免仅依据当前页推荐设备。
- PUT 需携带 CSRF、清单版本和 `{"device_id":"<uuid>","agent_id":"<uuid>","requested":true,"confirm":true}`。撤回时将 `requested` 设为 false。返回两个设备标识、`network_id`、`requested`、更新后的 `revision` 和 `forwarding: false`。携带当前版本重复提交相同意图不会再次变更。新增申请要求所属设备已配对、待命验证完成，且由 Server 选定具备独立私网控制通道的同区节点。冻结时返回 409，分区冲突返回 403，缺少可用路由返回 503。冻结或离线期间仍可撤回。
- `unassigned` 表示没有对应节点，`pending` 表示等待当前版本的回执，`acknowledged` 表示节点已确认失效通知。回执不能证明当前在线或设备获准加入。删除和移除后，未确认的撤销通知会继续保留至收到匹配回执。

离线设备的[原节点到期退役](routes.zh-CN.md)时，即使 Server 在截止时刻停机且旧监听已移除，申请也会转为 `unassigned`。原申请时间、会员冻结状态和旧回执证据均保留。同分区的新路由须通过认证并完成证明后，申请才会关联新节点。新节点仍须确认自己的版本。这些步骤都不会开启转发。

## 可选的本机通知通道

在对应待命节点的 `routes.json` 配置 `region` 和 `network_control`，例如 `127.0.0.1:18448`。同目录下新建仅本用户可读写的 `network/`，放入独立的 `control-ca.der`、`control.der`、`control.key` 及固定的 `instance.der`。客户端证书通用名必须为 `<instance_id>.network`。使用独立的 IPv4 本机非特权端口，各角色不得共用密钥。未配置此监听的原有环境继续可用。[私网控制 V1](https://github.com/Digital-Network-7/DN7-Core/blob/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/contracts/network/v1/README.zh-CN.md) 只传送失效通知。

每个节点仅一条通过认证的 TLS 1.3 连接可接收变更。重连先重放、补齐新版本、完成同步，之后等待变更或定期复核。回执须在 5 秒内经同一连接返回，完整匹配节点、请求标识和变更内容。重试等待 1、2、最多 4 秒，每次更新请求标识。新版本取代旧任务，未收到回执也不影响本地降级。此通道不能下发设备、地址、公钥或转发租约。
