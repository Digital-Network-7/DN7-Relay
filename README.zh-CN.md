<p align="center">
  <a href="https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Relay · 中继服务端</h1>
<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

DN7 的数据平面。每个中继节点都可以独立替换，负责连接客户端与目标服务器，并在内存中维护当前会话状态。

> 当前处于规划阶段。下列功能是首阶段的设计目标，尚无可运行版本。

## 首阶段计划

- 向 DN7 Server 注册，定期上报节点状态、负载和流量用量。
- 校验会话授权，转发 SSH 终端数据、SFTP 文件和实时监控指标。
- 执行账户带宽限制与流量优先级策略，保障交互式终端的响应。

## 节点替换

节点进入排空状态后停止接收新会话，等待已有会话结束。突发故障可能中断连接，客户端可重新申请节点。主机资产和凭据由 DN7 Server 持久保存。

## 相关项目

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server/blob/main/README.zh-CN.md) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp/blob/main/README.zh-CN.md) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp/blob/main/README.zh-CN.md)

[查看全部项目](https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md) · [提交问题或建议](https://github.com/Digital-Network-7/DN7-Relay/issues)
