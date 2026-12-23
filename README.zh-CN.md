<p align="center">
  <a href="https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Relay · 中继服务端</h1>
<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

DN7 Relay 是 DN7 的数据平面。**M2.1–M2.2** 可以在一台机器上验证终端会话的授权与撤销。

[本地联调环境](tools/lab/README.zh-CN.md)分别运行测试授权服务、中继和客户端，使用 HTTPS、WSS 和双向 TLS 认证的控制连接。模拟目标只记录连接与 PTY 请求次数，不连接真实主机，也不启动 Shell。真实 SSH 计划在 M2.3 接入。

## 构建与测试

在 macOS 或 Linux 上安装 [rustup](https://rustup.rs/)、C 编译工具链和支持 SHA-256 仓库的 Git。[rust-toolchain.toml](rust-toolchain.toml) 固定 Rust 1.100.1，最低支持 1.96.0。

首次准备需要联网，在仓库根目录执行以下命令。

```sh
sh scripts/core.sh prepare
cargo fetch --locked
```

[core.lock](core.lock) 固定 [DN7 Core v0.1.0-rc.1](https://github.com/Digital-Network-7/DN7-Core/tree/v0.1.0-rc.1) 和 V1 协议。`prepare` 核对远端标注标签所指向的完整 SHA-256 提交号，仅在 `.deps/DN7-Core` 不存在时创建检出。Cargo 通过本地路径引用 Core，单靠 [Cargo.lock](Cargo.lock) 无法核验这份代码的提交号。

工具链与依赖缓存完成后，可离线执行以下检查。多进程测试需要有权限监听和连接本机回环端口。

```sh
sh scripts/core.sh check
cargo check --workspace --all-targets --frozen
cargo test --workspace --frozen
```

锁文件、校验脚本或 Core 目录变化时，[Cargo 构建脚本](build.rs)也会执行离线校验。`check` 会拒绝缺失的检出、与锁文件不符的标签或 HEAD，以及本地改动，包括未跟踪和被忽略的文件。检查会保留已有文件。`sh scripts/test-core.sh` 用临时本地镜像复验这些错误。[CI](.github/workflows/ci.yml) 覆盖两个系统和两个工具链。

## 验证授权流程

```sh
cargo test --frozen -p dn7-relay-lab --test processes
```

[多进程测试](tools/lab/tests/processes.rs) 自动选择本机回环端口、创建临时凭据，验证 137 列 × 43 行的会话进入 `ready` 状态，并在撤销授权后关闭。手动运行三个进程请参阅[联调说明](tools/lab/README.zh-CN.md)。

## 生产程序

执行 `cargo build --frozen --release -p dn7-relay --bin dn7-relay` 单独编译生产程序。当前仅提供两种模式。缺少[节点配置](src/config.rs)或所需的 [TLS 身份材料](src/tls.rs)，或加载校验失败时，两种模式均拒绝启动。

| 命令 | 行为 |
| --- | --- |
| `dn7-relay --check <dir>` | 加载配置和身份材料后退出，不监听端口。 |
| `dn7-relay --standby <dir>` | 仅在配置的本机回环管理地址提供 HTTP 探针。`/livez` 返回 200，`/readyz` 始终返回 503，`/metrics` 提供控制连接状态和已占用的会话槽位数。 |

目录中需要 `node.json`、`terminal.der`、`terminal.key`、`instance.der`、`instance.key` 和 `control-ca.der`。证书使用 DER，私钥使用 PKCS#8 DER。两种模式都不接收会话。生产部署请排除测试工具和测试凭据。

## 相关项目

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server/blob/main/README.zh-CN.md) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp/blob/main/README.zh-CN.md) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp/blob/main/README.zh-CN.md)

[查看全部项目](https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md) · [提交问题或建议](https://github.com/Digital-Network-7/DN7-Relay/issues)
