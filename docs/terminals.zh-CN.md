# 本地终端授权

[English](terminals.md) · **简体中文** · [浏览器接口](api.zh-CN.md) · [Core V1](https://github.com/Digital-Network-7/DN7-Core/blob/v0.1.0-rc.1/contracts/v1/protocol.zh-CN.md)

登录与资产服务可独立运行。没有 Relay 映射时，能力列表为空，创建终端会被拒绝。每个控制进程独占一个数据目录，当前通过回环地址接入一个明确核准的 Relay 实例。

## 配置步骤

1. [启动 Server](../README.zh-CN.md#启动)，创建测试账户、身份及关联该身份的设备，记下账户、设备、身份 ID 与两份资产版本，然后停服。
2. 准备独立控制面 CA 和角色不同的叶证书。将下列文件放入权限为 `0700` 的私有目录，禁止与 Relay 共用该目录。

| 文件 | 用途 |
| --- | --- |
| `control-ca.der` | 控制面信任根 |
| `control.der`、`control.key` | 包含 IP SAN 且允许服务端认证的 Server 叶证书，以及权限为 `0600` 的 PKCS#8 DER 私钥 |
| `instance.der` | 核准本次启动使用的 Relay 客户端叶证书。私钥仅由 Relay 保管。 |
| `relay.json` | 管理员核准的精确资产映射，见下方示例 |

3. 替换示例值。请从可信渠道核验 SSH 主机密钥算法和 SHA-256 指纹，示例中的占位指纹会被拒绝。每次启动实例都使用新的 UUIDv4 和客户证书。两个端点须为不同的回环地址，WebApp 主机与终端主机也要不同，避免浏览器将登录 Cookie 发给 Relay。
4. 带映射重新启动 Server，再启动配套的 Relay。Relay 主动连接 `wss://127.0.0.1:18443/relay/v1/control`。处理控制消息前，Server 做双向 TLS 验证并精确核对叶证书。连接 SSH 的是 Relay。授权中只包含身份引用，Relay 仍需配置获准的外部身份，并独立执行主机密钥和目标地址校验。

```json
{
  "control": "127.0.0.1:18443",
  "terminal": "127.0.0.1:17443",
  "relay_id": "8b2bb7d9-cd36-4ef9-ae42-f676d15b354b",
  "instance_id": "692ebac0-9cea-4965-8b6a-2221f2baa73f",
  "bindings": [
    {
      "owner_id": "b38a2dab-d85b-4460-8623-48f4708c8d4c",
      "device_id": "60dfd436-537c-4c5a-9656-b7565b816ed6",
      "device_version": 1,
      "identity_id": "a138f1bf-da39-46d4-bcc7-004f97b114a0",
      "identity_version": 1,
      "host": "gateway.example.invalid",
      "port": 22,
      "username": "operator",
      "kind": "private_key",
      "algorithm": "ssh-ed25519",
      "fingerprint": "SHA256:<independently verified fingerprint>",
      "budget_ref": "local-test-budget"
    }
  ]
}
```

```sh
cargo run --frozen -- --data-dir .local --relay-dir .local/node --origin http://localhost:5173
```

映射逐项匹配账户、设备与身份的关联、版本、目标及身份元数据。修改资产会使相关授权失效，管理员复核并更新映射后重启，才能接收新会话。进程重启时废弃所有未决票据和会话。切换控制连接也会隔离旧代次，禁止继承授权。

终端控制连接双方协商 `X-DN7-Admission: 1` 后，Relay 首次连接时报告准入状态，接单期间每 5 秒刷新一次，停止接单时立即上报。收到 `stopped` 或连续 15 秒未收到新信号时，Server 隐藏终端能力，暂停签票、换票和兑票。超时后可凭新的 `ready` 恢复，明确停止则持续到本代控制连接结束。状态查询、取消和已兑票会话继续遵守原有校验与期限。旧版对端不交换这些信号，Relay 本地排空时 Server 仍可能签票。

## 浏览器请求

使用[同源登录与 CSRF 请求头](api.zh-CN.md#账户)。以下接口的前缀为 `/api/v1/sessions`。三个 POST 共用完全相同的 [Core V1 创建请求体](https://github.com/Digital-Network-7/DN7-Core/blob/v0.1.0-rc.1/contracts/v1/fixtures/valid/request/create.json)。每次用户主动创建会话时生成一个规范 UUIDv4 作为 `Idempotency-Key`，后续查询或恢复要保留同一键。

| 请求 | 结果 |
| --- | --- |
| GET `/capabilities` | 200 和 `{items:[{device_id,identity_id,device_version,identity_version,relay_url}]}`。返回值仅用于展示。客户端在拨号和发送票据前必须独立核准完整 WSS 地址。 |
| POST 前缀本身 | 201 和 V1 分配结果。票据只用于一次附接。 |
| POST `/status` | 200 和 `{session_id,state,generation}`，代次为十进制字符串。响应不包含票据。 |
| POST `/replace` | 200 和替换分配。额外发送 `X-Ticket-Generation: 1`，限未过期、未兑换的首张票兑换前替换一次。 |
| DELETE `/{session_id}` | 204 空响应。撤销同一登录会话中的待兑换票据或当前授权。票据不得出现在路径中。 |

除[通用错误](api.zh-CN.md#错误)外，还会返回 `session_denied`（403）、`not_found`（404）、`operation_conflict`（409）与 `relay_unavailable`（503）。响应丢失先查询状态，重新申请须由用户主动触发。禁止自动回放输入。

## 存储与期限

SQLite 记录标准化的请求、归属、分配元数据、进度、最终状态，以及登录与幂等键的摘要。票据的带密钥校验值和租约状态只保留在进程内存。完成的记录满 24 小时后可在新签发时清理。提交失败即关闭受影响的控制代次。登出或登录轮换使原浏览器的授权失效。资产变更需先验证所有权。

票据有效期最长 30 秒，兑换后建立阶段最多 20 秒，租期最长 60 秒，清理期限 5 秒。登录和证书的有效期同时生效。撤权事件在事务提交成功后发送。若被阻塞的授权响应在写出前失效，服务会终止写入并关闭连接。重复续租只确认剩余时间。单个请求被拒绝不会关闭整条控制通道。发现断连即停止相关授权。浏览器登录与资产变更在相同的串行数据库操作中核查。

执行 `cargo test --frozen --test api -- terminal::` 可运行[控制通道测试](../tests/terminal/mod.rs)。测试会生成私有证书并在回环地址运行真实 mTLS 与 WebSocket，不连接 SSH 主机。[在线计量](metering.zh-CN.md)使用独立的控制角色。动态调度、凭据交付、策略分发与生产部署仍需单独实施。

## SSH 主机密钥复核

新的用户复核模式需在 Server 对应绑定里添加 `"require_owner_confirmation": true`。同一设备的终端和文件角色设置必须一致。启用前请阅读[复核流程](host-keys.zh-CN.md)。
