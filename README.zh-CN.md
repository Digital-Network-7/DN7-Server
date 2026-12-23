<p align="center">
  <a href="https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Server · 核心服务端</h1>
<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

DN7 的控制平面，负责持久保存账户与主机信息、校验连接请求，并调度承载实时会话的中继节点。

> 当前处于规划阶段。下列功能是首阶段的设计目标，尚无可运行版本。

## 首阶段计划

- 管理账户、登录会话、设备访问和多因素认证。
- 同步各客户端的主机资产、凭据关联和快捷指令。
- 记录订阅和用量，执行账户配额策略，并按节点健康状况和可用容量分配中继。

## 建立连接

客户端申请连接已保存的主机。DN7 Server 校验账户、选定节点并返回会话授权。客户端直接通过该节点传输终端数据和文件，节点将用量上报给 DN7 Server 汇总。

## 相关项目

[DN7 Relay](https://github.com/Digital-Network-7/DN7-Relay/blob/main/README.zh-CN.md) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp/blob/main/README.zh-CN.md) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp/blob/main/README.zh-CN.md) · [DN7 Admin](https://github.com/Digital-Network-7/DN7-Admin/blob/main/README.zh-CN.md)

[查看全部项目](https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md) · [提交问题或建议](https://github.com/Digital-Network-7/DN7-Server/issues)
