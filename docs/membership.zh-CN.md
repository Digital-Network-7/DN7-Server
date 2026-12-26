# 个人会员

[English](membership.md) · **简体中文** · [浏览器接口](api.zh-CN.md) · [管理员权限](admin.zh-CN.md)

新账户默认使用 Free。系统管理员可以为测试账户授予有明确期限的个人权益。未接入支付、订单、团队权益、终身方案或自动续费。付费档位不授予后台权限。

| 档位 | 月费（元） | 年费（元） | 带宽 | 调度 |
| --- | --- | --- | --- | --- |
| Free | 0 | 0 | 高速（10 Mbps） | 常规（第三顺序） |
| Pro | 2.99 | 29.90 | 极速（30 Mbps） | 优先（第二顺序） |
| Ultra | 9.90 | 99.00 | 极速（30 Mbps） | 优先（第一顺序） |

北京时间 2027 年 6 月 30 日（含）前，Pro 优惠价为**每月 0.99 元、每年 9.90 元**。2027 年 7 月 1 日 00:00（UTC+8）起恢复表中原价。年费为月费的 10 倍。服务器在每次请求时通过 `monthly_fen` 和 `yearly_fen` 返回当前价格。会员时钟到达截止时间后，系统时钟回拨不会恢复优惠。

前端只显示括号前的名称。括号内为上下行合计带宽上限和实际调度顺序。Pro 与 Ultra 都显示“优先”，Server 仍分别下发 `priority` 2 和 1，Free 为 3。

可选的[本地 Relay 计量服务](metering.zh-CN.md)根据套餐授权总速率和调度顺序，月额度需明确配置。终端状态和文件进度无法证明实际用量。

## 浏览器接口

`GET /api/v1/account/membership` 使用当前登录身份，不接受用户选择参数。响应为私有数据并禁止缓存。

| 字段 | 含义 |
| --- | --- |
| `plan`、`revision` | 当前档位 `free`、`pro` 或 `ultra` 及单调递增的个人权益版本 |
| `starts_at`、`ends_at` | Unix 秒，含起点、不含终点。Free 无期限。 |
| `period` | UTC 自然月，结构为 `{starts_at,ends_at}`。时钟回拨时返回 null，直至恢复。 |
| `usage` | 有已核验的计量快照之前始终为 null。不能据此认定用量为零或无限量。 |
| `plans` | 每档一项。`monthly_fen`、`yearly_fen` 为整数人民币分。其余字段为 `plan`、`speed_mbps`、1 到 3 的 `priority`、`monthly_high_speed_bytes`、`overage_kbps`。 |

私有数据目录可放置 `membership.json`，重启后生效。缺少配置文件时，月度高速额度及超额速率均未设置。文件存在时须列出三档，单个字段允许省略或为 null。月度额度使用规范无符号 64 位十进制字节字符串，`"0"` 表示不含高速流量。超额速率使用十进制千比特每秒，须为正整数且低于该档高速上限。

```json
{
  "free": {"monthly_high_speed_bytes": null, "overage_kbps": null},
  "pro": {"monthly_high_speed_bytes": null, "overage_kbps": null},
  "ultra": {"monthly_high_speed_bytes": null, "overage_kbps": null}
}
```

## 管理员操作

系统管理员使用独立的[管理接口](admin.zh-CN.md)。`GET /admin/v1/accounts/{id}/membership` 仅返回当前权益及其版本。PUT 使用相同路径，携带新的规范 UUIDv4 `Idempotency-Key`、`X-CSRF-Token` 以及带双引号的 `If-Match` 权益版本。暂停账户使用另一套版本号。

- `grant` 为当前 Free 账户授予 Pro 或 Ultra。
- `replace` 明确结束现有付费档位，并立即切换到另一个付费档位。剩余时间不叠加。
- `end` 立即回到 Free。下方是完整的结束请求。

```json
{
  "command": "end",
  "plan": "free",
  "ends_at": null,
  "reason": "review",
  "confirm": true
}
```

每次操作均需明确确认，原因限 `request`、`review` 或 `security`。授予付费权益须填写未来的 `ends_at`，最长一个 UTC 日历年，闰日周年截到 2 月 28 日。暂停账户不允许修改。权益、幂等记录和审计事件在同一事务中提交。旧版本返回 412，同键不同操作者、对象、版本或输入返回 409。原样重试返回首次成功的 200 结果并记录重放。请重新读取当前状态。

启动、账户及管理访问时检查到期。结束时间以约定截止点记录，版本递增，账户回落至持续 Free。数据库保存已观察到的最新时间，防止回拨后恢复过期权益。时间回拨期间冻结新变更。旧版本按正常流程创建的 Free 账户保留原创建时间。若有手工写入且无到期时间的付费账户，迁移会停止并要求核查。排查时保留完整私有数据目录。

## 用量历史

`GET /api/v1/account/usage?limit=2` 返回当前登录账户的只读快照，禁止缓存。可选参数 `limit` 只接受单个 1 至 12 的十进制整数，默认 6。拒绝其他参数、重复键、前导零和用户选择参数。响应不包含任务、主机、凭据或 Relay 标识。

```json
{
  "metering_enabled": true,
  "as_of": 1796742000,
  "periods": [
    {
      "starts_at": 1796083200,
      "ends_at": 1798761600,
      "usage": {
        "uploaded_bytes": "100",
        "downloaded_bytes": "50",
        "high_speed_bytes": "140",
        "reserved_bytes": "10",
        "frozen_bytes": "6"
      }
    },
    {
      "starts_at": 1793491200,
      "ends_at": 1796083200,
      "usage": null
    }
  ]
}
```

- `as_of` 为读取账户时的 UTC Unix 秒。首个账期包含该时刻，较早账期按自然月逆序连续排列。每个区间含起点、不含终点。发现时钟回退时，`as_of` 为 null，`periods` 为空数组。
- `metering_enabled` 表示当前 Server 配置是否启用计量。只维护账户时仍能读取历史记录。没有证据的月份返回 `usage: null`。有已核验任务且确认零字节时可以显示明确的零值。
- 五个字节字段均为精确的无符号 64 位十进制字符串，请采用整数运算。已确认流量为上行与下行之和，已确认高速量是其中的子集。迟到的确认写入任务原本所属的账期。
- `reserved_bytes` 表示全部未核销高速预留。其中的 `frozen_bytes` 包括待证实的高速写入及已停止、失联份额的未归还余额。示例中十字节预留有六字节被冻结，另有四字节留给活动任务。已确认流量仍为 150 字节。
- 原会员接口保持既有字段，只有历史接口单列冻结子集。切换档位不会清空先前用量。展示旧月份时请避免直接套用当前档位的限额。

[用量接口测试](../tests/membership/mod.rs) · [预留与重启测试](../tests/terminal/traffic.rs) · [读取索引](../migrations/0011_traffic_history.sql)

## 计量规则

- 流量按自然月独立统计，切换会员不清空已确认用量，迟到报告计回原账期。
- 同一账户的上下行合计速率、突发与剩余高速字节在**全部进程和节点**间分配。文件与终端实例使用独立、有界份额并共享账户上限。速率份额到期后可重分，未经核实的高速额度冻结至对账完成。
- 每份额度绑定账期、Relay、进程、控制代次及预算租约。仅按已确认用户载荷计一次，排除控制帧、协议封装及 Agent 重复链路。每 15 秒和任务结束时上报累计量。Server 同一事务内核对任务和序号，仅按差值入账，忽略旧报告及完全相同的重复报告，标记矛盾计数。
- 已核验的快照使用十进制字符串 `uploaded_bytes`、`downloaded_bytes`、`high_speed_bytes`、`reserved_bytes` 和 Unix 秒 `as_of`。已分配但未确认消耗或归还的高速字节属于预留，不计入已用量。
- 计量优先级不参与节点或区域选择。[新请求选点规则](node-budget.zh-CN.md#新请求选点)按实测延迟比较符合准入条件的路径。

[套餐测试](../tests/membership/mod.rs) · [权限测试](../tests/admin/membership.rs) · [迁移脚本](../migrations/0006_memberships.sql)
