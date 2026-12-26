# 文件任务授权

[English](transfers.md) · **简体中文** · [浏览器接口](api.zh-CN.md) · [Transfer V1](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/README.zh-CN.md)

列目录、下载、上传均独立授权。关闭终端保留文件任务。退出、登录轮换、账户暂停和资产变更会撤销对应任务。文件数据在浏览器和获批的 Relay 之间直接传输。

## 本机配置

1. 创建测试账户、保存 SSH 身份并关联设备，记录两个资产版本。本机集成仅允许 `127.0.0.1`、私钥认证和已核准的 Ed25519 主机密钥。使用独立的测试目标和受限账户。SSH 签名私钥、目标根目录和 CA 私钥由 Server 以外的角色保管。
2. 新建权限为 `0700` 的目录，存放 `transfer.json`、`control-ca.der`、`control.der`、`control.key` 和 `instance.der`。使用独立 CA、仅限服务端认证且 SAN 包含监听 IP 的 Server 证书、配套的 `0600` PKCS#8 DER 私钥和仅限客户端认证的 Relay 公开叶证书。客户端私钥仅由文件 Relay 持有。各角色使用独立密钥。文件和终端实例可共享逻辑 `relay_id`，须使用不同的 `instance_id`、地址、CA 和凭据。
3. 替换下方示例值。同一所有者的终端和文件绑定使用同一独立预算引用。两端分别核对目标、身份、主机指纹、授权根目录、操作集合及上限。操作允许任意非空子集，大小上限使用十进制字节字符串。
4. Server 配置 HTTPS 浏览器来源，与数据服务分开主机名。文件 Relay 连接 `wss://127.0.0.1:18445/relay/v1/transfers`。浏览器独立配置允许的 HTTPS 目标。Server 不向 Relay 转发账户凭据。

在可信预配工具中使用 [Core 文件绑定](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/crates/dn7-protocol/src/transfer/enrollment.rs)生成 `root_ref`，传入核准的绝对根目录和完整 SSH 公钥行。Server 启动时校验两端的公共字段，Relay 使用授权前独立计算包含本地字段的引用并比对。端点、浏览器来源、目标、版本、预算或操作集合变更后需要重新核准，操作次序可以改变。该引用属于公开配置标识，须另行保护并核验原始授权。

```json
{
  "control": "127.0.0.1:18445",
  "data": "127.0.0.1:17445",
  "relay_id": "8b2bb7d9-cd36-4ef9-ae42-f676d15b354b",
  "instance_id": "0fafb7a0-79ed-4524-bc65-8becbf92a96a",
  "bindings": [
    {
      "owner_id": "b38a2dab-d85b-4460-8623-48f4708c8d4c",
      "device_id": "60dfd436-537c-4c5a-9656-b7565b816ed6",
      "device_version": 1,
      "identity_id": "a138f1bf-da39-46d4-bcc7-004f97b114a0",
      "identity_version": 1,
      "host": "127.0.0.1",
      "port": 2222,
      "username": "operator",
      "kind": "private_key",
      "algorithm": "ssh-ed25519",
      "fingerprint": "SHA256:<independently verified fingerprint>",
      "budget_ref": "local-test-budget",
      "root_ref": "<reference from trusted file enrollment>",
      "operations": [
        "list",
        "download",
        "upload"
      ],
      "max_bytes": "10485760"
    }
  ]
}
```

```sh
cargo run --frozen -- --data-dir .local --origin https://localhost:5173 --transfer-dir /path/to/private/file-control
```

文件控制连接独立于终端协商 [Relay 准入状态](terminals.zh-CN.md)。双方协商 `X-DN7-Admission: 1` 后，收到 `stopped` 或连续 15 秒未收到新信号时，Server 隐藏文件能力，暂停目录列举、下载和上传的签票与兑票。明确停止持续到本代控制连接结束。状态查询、对账、取消和已兑票任务继续遵守原有授权、计量和收尾规则。旧版对端不交换这些信号。

## 浏览器接口

使用[同源登录](api.zh-CN.md#账户)，写入携带 CSRF 请求头。以下路径相对于 `/api/v1/transfers`。每次创建生成一个规范 UUIDv4 `Idempotency-Key`。保留该键和原始请求直至结果明确。

| 请求 | 返回 |
| --- | --- |
| GET `/capabilities` | 200，`items` 每项含 `device_id`、`device_version`、`identity_id`、`identity_version`、`relay_origin`、`operations`、`max_bytes`。无可用授权时为空数组。 |
| POST 根路径 | 提交有效的 [Create](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/fixtures/valid/create.json) 后返回 201 [Issued](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/fixtures/valid/issued.json)。 |
| POST `/status` | 相同登录、幂等键与规范 Create 可查询 200 [Status](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/fixtures/valid/status.json)。不补发票据。 |
| POST `/reconcile` | 用户主动核对并阻止迟到创建。与创建时使用同一登录、CSRF 保护、幂等键及规范 Create。 |
| GET `/{id}` | 200，所有者可查询当前状态，重新登录后仍可读取。 |
| DELETE `/{id}` | 请求体为空。返回 200 和当前状态，重复取消保留原有停止结果。 |

创建可能遇到 403 `transfer_denied`、409 `operation_conflict` 或 503 `relay_unavailable`。任务不存在或无权查看时返回 404。响应丢失后先查状态，禁止自动重放上传或跟随重定向。仅向已核验的操作地址发送单个 Bearer 票据，禁止附带浏览器 Cookie。

单次 `/status` 返回 404 仅代表查询时的结果。未收到票据时，用户可选择 `/reconcile`。Server 在同一事务中确认已有任务并返回 HTTP 200 和 `{"created":true,"status":…}`，或阻止迟到请求创建后返回 HTTP 200 和 `{"created":false}`。两种结果都不会下发票据、传输文件或取消已有任务。遇到冲突、超时、响应无效或旧服务不支持时，继续保留待核对状态。禁止自动重试上传。

未创建的决定只存摘要，绑定当前所有者和登录。原样核对可重试，换登录或更改请求内容会冲突。同一登录最多保留 256 个未创建的决定，登录失效后自动清除。达到容量上限仍能读取已有状态和重复核对。用户明确重新传输时使用新键。

## 持久化与中断

票据最长 30 秒，租约最长 60 秒。有效期同时受登录和证书到期时间限制。票据仅能兑换一次。续租使用独立连续序号，相同请求标识重放最近一次续租时仅返回剩余毫秒数。

私有 SQLite 任务表保留规范化创建请求及其中的相对文件名、分配信息和任务结果。票据、文件正文及 SSH 凭据不入库。请保护数据目录和备份。本机版本保留任务记录供核查，后续需制定留存策略并接入跨节点预算核算。

先持久化进度与发布意图，再发送确认。只有完成接入校验的控制连接才生成新代次。断线、重启或数据库提交失败会关闭原授权。上传进入 `committing` 后，若发布请求明确未发出或被明确拒绝，可以接收原授权的 `failed` 回执，已确认的暂存字节照常计量。若失去确认，状态保留为 `uncertain`。保留任务 ID，核对 `cleanup_pending` 并独立核验目标端结果。禁止自动重复发布、删除目标或假定临时文件的归属。

执行 `cargo test --frozen --test api -- transfer::` 可运行[本机 mTLS 与 SQLite 恢复测试](../tests/transfer/mod.rs)。

## SSH 主机密钥复核

新的用户复核模式需在 Server 对应绑定里添加 `"require_owner_confirmation": true`。同一设备的终端和文件角色设置必须一致。启用前请阅读[复核流程](host-keys.zh-CN.md)。
