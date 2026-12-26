<p align="center">
  <a href="https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Server · 核心服务端</h1>
<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

DN7 Server 是第七网络的控制平面。现在可以在本机注册、登录、保存 SSH 主机、身份元数据和[个人快捷指令](docs/api.zh-CN.md#个人快捷指令)，并通过同源 [WebApp](https://github.com/Digital-Network-7/DN7-WebApp) 管理它们。数据与未过期的登录会话在重启后保留。用户可通过[账户安全](docs/api.zh-CN.md#登录记录与修改密码)查看有效登录、撤销其他浏览器的访问并修改账户密码。

[个人收件箱](docs/mail.zh-CN.md)已归入 Server，统一处理投递、存储、检索与邮箱授权。公网邮件投递尚未开放。

[私网配置](docs/networks.zh-CN.md)支持固定分区、方案额度、保留顺序和到期预览。尚未开启数据转发。

**本地联调阶段。** 默认测试模式以外部邮箱作为登录名。可在本机通过私有验证适配器启用[验证注册与年度改名](docs/enrollment.zh-CN.md)。暂未开放公网注册。身份只存名称、用户名和认证类型，不接收 SSH 密码或密钥。请勿在快捷指令中保存敏感信息。可由管理员为明确批准的设备和一台本机 Relay 开启 [Core V1 终端授权](docs/terminals.zh-CN.md)。可为预配置目标启用[设备所有者复核主机指纹](docs/host-keys.zh-CN.md)，同时约束终端与文件授权。独立的 [Agent 控制接口](docs/agents.zh-CN.md)支持预配本机安装的配对、替换、在线状态和撤销。[待命接口](docs/routes.zh-CN.md)验证 Agent 是否到达指定的 Relay。可选的[文件控制接口](docs/transfers.zh-CN.md)为独立核准的本机 Relay 逐项授权列目录、下载和上传。可选的[计量服务](docs/metering.zh-CN.md)在认证后的终端和文件进程间共享账户预算。可选的[物理节点预算](docs/node-budget.zh-CN.md)依据供应商用量快照，对同一台已核准的 Relay 开放转发、排空或锁停。Server 只处理控制消息。

## 身份验证

密码验证在计算前检查 DN7 已签发的 Argon2id v19 格式与参数，包括 19 MiB、两次迭代、一个并行通道、16 字节盐和 32 字节摘要。保留原密码字节，不接受其他 PHC 参数。本次未启用公网注册或邮件发送。

### 独立凭据服务

用 `cargo build --bins --frozen` 构建两个程序。以独立系统用户运行 `dn7-credentiald SOCKET SERVER_UID [SHARED_GID]`。套接字必须使用绝对路径，直接父目录归凭据进程所有，祖先目录也须可信。单用户目录权限为 0700，指定与 Server 共享的专用组时为 0710。对应的套接字权限为 0600 或 0660。已有文件会阻止启动。仅在旧进程退出后由监督进程清理运行目录。

以指定的 Server 系统用户运行 `dn7-server credential-status SOCKET DAEMON_UID`。双方通过内核核验对方的 UID。唯一成功响应为 `LOCKED`。身份错误、格式异常、超时或无法连接都会使查询失败。这些状态均不得开放凭据操作。进程不接收秘密，尚无解锁、存储、签名或解密接口。

### Relay 双向认证预检

使用普通用户、Python 3.9 及以上版本和 OpenSSL 3 执行[双程序回归](scripts/test-preflight.py)。如需指定可执行文件，可设置 `OPENSSL`。测试在临时目录生成独立 CA 和密钥，核对双方退出码。替换证书时出现两次连接被拒绝是预期结果。

```sh
python3 -B scripts/test-preflight.py target/debug/dn7-server ../DN7-Relay/target/debug/dn7-relay
```

跨机测试通过私有传输连接两端回环地址。先运行 `dn7-server verify-relay DIR`，再运行 `dn7-relay --verify-server DIR`。两端分别使用专用 0700 目录，目录内所有文件权限为 0600。`proof.json` 仅含 `relay_id`（同一 UUIDv4）和 `control`（各自回环地址与端口）。放入 `proof-ca.der`、`proof-server.der`、`proof-relay.der` 和本机专属的 PKCS#8 DER 私钥 `proof-server.key` 或 `proof-relay.key`。测试根私钥留在独立签发环境，禁止与业务角色共用。

TLS 1.3 预检固定双方叶证书，校验 `api.dn7.cn` 服务端域名、客户端证书标签 `dn7-preflight-<relay_id>`、各自专属证书用途与 WSS 路径 `/relay/v1/preflight`。每次运行最多接受一个连接，双方均成功才算通过。预检不写库，不激活节点，不续签证书，不向任何目标授予访问权。完成后清理测试材料。

## 启动

在 macOS 或 Linux 上安装 [rustup](https://rustup.rs/) 和 C 编译工具链。构建会编译内置 SQLite，并要求 Git 支持 SHA-256 仓库。[工具链](rust-toolchain.toml)固定 Rust 1.100.1，最低支持 1.96.0。

```sh
sh scripts/core.sh prepare
cargo fetch --locked
cargo run --frozen -- --data-dir .local --origin http://localhost:5173
```

- 在仓库根目录执行。[Core 锁文件](core.lock) 固定 `.deps/` 下的协议依赖。首次准备会验证终端协议的标注标签和 Agent、Transfer、文件预配、Route、计量、主机密钥复核和共享策略模块的固定提交，并确认终端契约、Agent 契约及共享类型与各自基准一致。后续构建离线校验检出内容。首次运行会创建权限为 `0700` 的 `.local` 目录和 `0600` 的 `control.sqlite3` 文件。请让父目录由服务账户控制。程序拒绝权限过宽的目录、数据库软链接以及不认识的迁移记录。
- 仅监听回环地址，默认 `127.0.0.1:18700`，可通过 `--listen` 修改。让 WebApp 的同源代理将 `/api/` 转发到这里，保留原始 `Origin`。浏览器使用 `localhost`，与联调 Relay 的 `127.0.0.1` 区分。
- `--origin` 是浏览器看到的精确来源，不带路径或末尾斜杠。HTTP 只接受 `localhost`。浏览器若限制本机 Secure Cookie，请使用受信任的本地 HTTPS，并对应修改 `--origin`。请勿把此服务直接开放到公网。
- 停止服务可用 Ctrl+C 或 SIGTERM。数据库启用了 WAL，请在完整停止后备份整个私有目录，包含日志文件。先在独立副本上验证升级。

每个已绑定的 TCP 控制监听器独立处理临时 `accept` 错误，仅暂停接收新连接。已有连接、授权期限和停机流程继续生效。反复出现 `listener retry scheduled` 时，请检查文件描述符和内存用量。每个监听器每 15 秒最多告警一次，告警后首次成功接收连接时记录 `listener recovered`。连接错误从 10 毫秒开始等待，资源不足从 100 毫秒开始，逐次加倍，最长 1 秒。遇到不可恢复的错误，或连续故障已等待 40 次或已持续 30 秒后再次失败，服务仍会停止。HTTP 和一次性 Relay 预检保留各自的错误处理。

私有收件箱和 `dn7-credentiald` 的 Unix 套接字对本地接收错误使用相同的重试上限，保留对端 UID 校验、请求期限和并发限制。绑定失败、遗留套接字和凭据查询失败仍按原规则处理。

[浏览器接口与错误码](docs/api.zh-CN.md) · [终端控制](docs/terminals.zh-CN.md) · [文件任务授权](docs/transfers.zh-CN.md) · [Agent 配对](docs/agents.zh-CN.md) · [Agent 待命](docs/routes.zh-CN.md) · [运维管理](docs/admin.zh-CN.md) · [个人会员](docs/membership.zh-CN.md) · [Relay 用量计量](docs/metering.zh-CN.md) · [物理节点预算](docs/node-budget.zh-CN.md) · [数据库迁移](migrations/) · [独立进程测试](tests/process.rs)

[管理后台](https://github.com/Digital-Network-7/DN7-Admin)使用单独预配的管理员身份、专用 HTTPS 来源与独立监听器。只有明确设置 `--admin-dir` 才启用。面向用户的浏览器路由不提供管理操作。

### WebApp 跨源访问

已有账户可用 `dn7-server --data-dir DIR --webapp-api --listen 127.0.0.1:18700` 启动服务。此模式关闭注册，与 `--origin` 互斥。保持回环监听，由受信任的反向代理在 `api.dn7.cn` 终止 TLS，拒绝其他主机名，仅通过 HTTP/1.1 转发 `/api/v1/` 下的请求，包括 OPTIONS。原样传递 Host、Origin 和 Sec-Fetch-Site，由服务端处理 CORS。管理后台继续使用独立的私有监听器和主机名。

## 验证

```sh
sh scripts/core.sh check
sh scripts/test-core.sh
cargo fmt --all -- --check
cargo clippy --all-targets --frozen -- -D warnings
cargo test --frozen
cargo build --release --frozen
```

[CI](.github/workflows/ci.yml) 在 macOS 与 Ubuntu 上使用两版 Rust。独立进程测试需监听随机回环端口，全部凭据与数据均为临时生成。测试覆盖持久化、登出、并发编辑、跨账户权限、错误请求与迁移保护。

## 在线加密备份

使用[独立备份程序与恢复演练](docs/backup.zh-CN.md)生成包含已提交 WAL 的一致快照，归档已封组的计量证据。Server 运行不依赖 S3。备份功能按需启用，自动删除保持关闭。

## 演练停机备份与升级

[升级检查](scripts/test-upgrade.py)使用[第 13 版数据库对应的历史构建](https://github.com/Digital-Network-7/DN7-Server/commit/8c42d28360550d08948603475c96fc9c438df26e9bc11a479765be1904269a38)和当前候选构建。请用普通测试账户，将两份可信构建分别存放在独立目录，准备 Python 3.9 以上及 SQLite 3.37 以上。脚本自行生成私有测试数据，只监听随机回环端口，不接受外部数据库。

```sh
python3 -B scripts/test-upgrade.py --previous /path/to/schema-13/dn7-server --candidate target/release/dn7-server
```

演练先正常关闭旧服务，复制整个数据目录，在副本上升级。它检查两个账户、三份浏览器登录、身份引用、设备、快捷指令、Free 会员状态与 SQLite 完整性。撤销一份登录后重启新服务，再用单独副本验证旧程序拒绝较新的数据库。最后让旧程序读取原始备份的另一份副本，并核对源目录与备份均未改变。

**备份保留的是备份时的权限。** 恢复旧快照可能使之后的改密、撤权及用量变更失效。应保持恢复环境与客户端、Relay 隔离，直到核对后续变化并处理过期权限。生产环境的自动恢复流程仍待设计。不要用旧程序打开正在使用的数据目录。

## 后续工作

- 补充经认证的实时主机指纹观察上报、临时凭据交付和多节点自动调度。
- 扩展设备访问权限与凭据管理。开放公网注册前验证真实邮件服务、账户恢复和多因素认证策略。
- 接入获授权的 Agent 数据传输、支付处理、审计核销和动态跨节点配额。当前 SQLite 方案面向单节点本地控制平面。

## 相关项目

[DN7 Agent](https://github.com/Digital-Network-7/DN7-Agent/blob/main/README.zh-CN.md) · [DN7 Relay](https://github.com/Digital-Network-7/DN7-Relay/blob/main/README.zh-CN.md) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp/blob/main/README.zh-CN.md) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp/blob/main/README.zh-CN.md) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin/blob/main/README.zh-CN.md)

[查看全部项目](https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md) · [提交问题或建议](https://github.com/Digital-Network-7/DN7-Server/issues)
