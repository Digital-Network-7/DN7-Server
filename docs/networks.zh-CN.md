# 私网配置

[English](networks.md) · [Server](../README.zh-CN.md)

同源联调接口只保存私网配置。托管 WebApp 接口尚未开放这些路由。控制器与 HTTP 服务要同时运行，这样用户离线后也能按时处理会员到期。独立程序会自动启动控制器。

## 用户接口

使用浏览器会话并校验来源。所有写操作还需 CSRF 请求头和带双引号的 `If-Match`，后者使用**整个清单**的版本号。成功返回 200 和最新完整清单。收到 412 或写入结果不确定时，先重新获取清单再让用户决定是否重试。

| 方法和路径 | 请求内容或作用 |
| --- | --- |
| GET `/api/v1/networks` | 按创建顺序获取清单 |
| POST `/api/v1/networks` | `{"name":"家庭","region":"mainland"}`，境外使用 `overseas`。名称去除首尾空白后为 1 至 48 个字符，同账户忽略大小写查重 |
| PUT `/api/v1/networks/order` | `{"network_ids":["<uuid>"]}`，按优先顺序提交本人的部分或全部私网 ID，空数组恢复默认顺序 |
| DELETE `/api/v1/networks/{id}` | 删除配置并保留待撤销记录 |

清单包含 `revision`、`plan`、`limit`、`remaining`、`ends_at`、`observed_at`、`notice_days`、`items` 和 `forwarding`。时间为 UTC 秒。每项包含 `id`、`name`、固定的 `region`、`created_at`、独立的 `revision`、从 1 开始的 `keep_rank`、`state` 和 `on_expiry`。无到期时间、次序、预测或提醒时传 JSON null。

Free 可保留一个中国大陆私网。Pro 和 Ultra 在两区合计可用两个和五个私网。先排除不合规分区，再按指定顺序保留，未指定的按创建时间补足。冻结配置可见且不占名额。修改顺序可能立即替换保留对象。设备数不参与额度计算。套餐不支持该区域返回 403 `network_region`。额度不足、名称重复分别返回 409 `network_limit`、`network_name_taken`。

## 到期与隔离

同一策略计算当前可用配置及回到 Free 后的结果。若有可用配置会被冻结，服务在到期前 7、3、1 天记录提醒。错过多个时点时只记录最近一档。续费后旧提醒自动失效。到期、暂停账户、调整配置状态与更新待通知的 Relay 版本在同一事务完成。时钟回退不会恢复已到期权益。单个私网变更只更新对应的通知。

独立管理监听的 `GET /admin/v1/overview/networks` 使用概览权限，按分区分别统计可用、两种冻结原因和账户暂停，分类互斥。回执只展示汇总数，删除网络后的未确认撤销也计入。接口不返回名称、账户标识、地址或设备资料。

`eligible` 表示已获得方案名额。`forwarding` 当前固定为 false。此清单不能证明已接入设备、获得转发权限或收到真实 Relay 回执。转发仍需独立区域核验、对端公钥验证及经过认证的加密通道。无线路时不会切到 SSH 或跨区连接。
