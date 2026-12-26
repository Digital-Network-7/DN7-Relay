<p align="center">
  <a href="https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Relay · 中继服务端</h1>
<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

DN7 Relay 承担 DN7 数据转发。本地环境已支持 Core V1 会话授权与交互式 SSH 终端，包括有界输入、输出窗口、调整尺寸、撤销和退出状态。

[本地联调环境](tools/lab/README.zh-CN.md)使用独立 HTTPS 授权服务和双向认证的 WSS 控制连接。既可用模拟目标注入故障，也可以运行本机回环 OpenSSH 的真实 PTY 与受限测试程序。[SSH 适配器](src/ssh.rs)在核验主机密钥后才请求身份。[本地节点](src/managed.rs)可连接独立的 DN7 Server，仅放行预先核准的回环目标。公网入口保持关闭。

运行 `dn7-relay --verify-server DIR` 可与配套 Server 命令执行[私有双向认证预检](https://github.com/Digital-Network-7/DN7-Server/blob/main/README.zh-CN.md#relay-双向认证预检)。程序完成一次专用 TLS 1.3 认证后退出，不能登记业务角色、安装身份或启动远程会话。

## 构建与测试

在 macOS 或 Linux 上安装 [rustup](https://rustup.rs/)、本地测试需要的 Python 3、OpenSSH 服务端工具（含 `sftp-server`）、C 编译工具链和支持 SHA-256 仓库的 Git。[rust-toolchain.toml](rust-toolchain.toml) 固定 Rust 1.100.1，最低支持 1.96.0。

首次准备需要联网，在仓库根目录执行以下命令。

```sh
sh scripts/core.sh prepare
cargo fetch --locked
```

[core.lock](core.lock) 固定终端基线 [DN7 Core v0.1.0-rc.1](https://github.com/Digital-Network-7/DN7-Core/tree/v0.1.0-rc.1)、[待命路由 V1 的提交](https://github.com/Digital-Network-7/DN7-Core/blob/da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e/contracts/route/v1/README.zh-CN.md)和[文件协议 V1 的提交](https://github.com/Digital-Network-7/DN7-Core/tree/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9)。`prepare` 核对标注标签、完整 SHA-256 提交号和 main 历史，确认终端协议和公共类型保持不变。还会验证[用量协议 V1](https://github.com/Digital-Network-7/DN7-Core/blob/b490690921df0f281dbf497d047885e68602767a8d055fadb4de848289702057/contracts/metering/v1/README.zh-CN.md) 所在提交没有更改已锁定的文件、Agent 和待命路由定义。[共享调度规则](https://github.com/Digital-Network-7/DN7-Core/tree/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/crates/dn7-policy)的提交单独锁定。只在 `.deps/DN7-Core-2d01779f8bf4` 不存在时创建检出，保留原有依赖。Cargo 使用带版本号的本地路径，两个包的编译期样例也使用同一个已验证目录。单靠 [Cargo.lock](Cargo.lock) 无法核验这份代码的提交号。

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

## 节点排空

终端与文件控制连接分别协商 [Relay 准入 V1](https://github.com/Digital-Network-7/DN7-Core/blob/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/contracts/admission/v1/README.zh-CN.md)。Relay 在处理业务前发送首个状态，正常接单期间每 5 秒刷新一次。进入排空或发出最后一份转发许可时立即通知停止，最后一次写入仍可在原期限内完成。Server 收到停止通知或连续 15 秒未收到就绪状态时，隐藏对应能力并停止签票、兑票。明确停止在本代连接内不可逆，重连时重新检查本地状态。两端都升级后才有这项保证。搭配旧端时本地限制依然有效，Server 仍可能发出无法使用的票。

终端、文件或 Agent 待命入口的 TCP 监听器遇到临时 `accept` 错误时，仅暂停接收新连接。连接错误从 10 毫秒开始等待，资源不足从 100 毫秒开始，逐次加倍，最长 1 秒。已有任务、原定截止时间和排空信号继续生效。遇到不可恢复的错误，或连续故障已等待 40 次或已持续 30 秒后再次失败，服务仍会停止。私有 HTTP 探针保留原有监听行为。

反复出现 `listener retry scheduled` 时，请检查文件描述符和内存用量。监听器每 15 秒最多告警一次，告警后首次成功接收连接时记录 `listener recovered`。恢复后排队的握手仍可能占满全部并发名额，超过上限的新连接仍会被拒绝。

已配置目标策略的中继收到 SIGTERM 或 Ctrl+C 后停止接单，就绪探针返回 503，排空指标变为 1，尚未完成的连接建立流程中止。已建立会话最多保留 5 分钟，期间仍受租约期限和撤销约束。第二次信号立即结束宽限期。清理阶段最多再用 5 秒完成关闭和状态上报，不再转发终端字节。

终端或文件续租回执给出的截止时间不变或提前时，Relay 遵守该截止时间，停止提前续租。若更早撤权或排空到期，仍立即停止。实际延长租期的回执继续沿用原有续租节奏。

[压力测试](tools/lab/tests/support/pressure.rs)覆盖输出窗口耗尽、输入阻塞、输入超限、非法累计回执和排空取消。使用真实时钟的阻塞测试覆盖两个方向，期间会多次续租。

64 KiB 的输入上限包含排队和正在写入的字节。相邻字节合并为不超过 32 KiB 的块，连续调窗之间没有输入才会合并。额外限制 512 条待处理命令，防止单字节与调整窗口交错时过度占用内存。

终端使用 WSS 的 443 端口时，浏览器的 `Host` 可以携带或省略 `:443`，IP 必须与配置逐字一致，IPv6 保留方括号。票据网址与端点许可清单仍须完全匹配。控制、待命和文件监听端口沿用各自的严格校验。

终端就绪 25 秒后，Relay 用 WebSocket Ping 检查双向可达性。每次只等待一个随机值匹配的 Pong，匹配后 25 秒再次检查。发送与等待回复共用 30 秒，超时按连接失败收尾，停止续租并结算。控制帧不计入终端业务字节，不能替代显示回执。健康终端可以保持空闲。

V1 只确认输出。浏览器发送缓冲区已清空，仍无法证明 SSH 写入成功。输入剩余空间不足 32 KiB 时，Relay 最多等 50 毫秒再读取下一条浏览器消息。一旦能容纳最大输入消息、输出额度耗尽或等待会越过停滞截止时间，就提前恢复读取。剩余空间恢复到至少 32 KiB 之前，后续流量无法重启这段等待。主动关闭、调窗和输出回执共用这条消息流。SSH 输出、续租、撤权和各项截止时间独立处理。

新消息会超出任一输入上限时，Relay 拒绝整条消息，以 `terminal.slow_consumer` 结束对应会话。SSH 写入、调整窗口、发送输出或等待输出回执连续 30 秒无进展时也使用这一致命错误码。V1 无法根据该码判断阻塞方向。非法回执仍返回 `protocol.invalid_state`。

收到远端退出码、退出信号或 EOF 后，立即停止接收新输入并取消待写操作。尾部输出与通道关闭共用一次 5 秒时限，后续退出通知不延期。收到信号时不生成虚构的退出码。撤权和其他授权截止条件仍然优先。

## 终端流量核对

本机 `/metrics` 按方向提供 `dn7_payload_bytes_confirmed_total`、`dn7_payload_bytes_pending` 和 `dn7_payload_bytes_unknown`。上行统计 SSH 通道成功接收的终端输入，下行统计向浏览器传输层成功写入的输出。它们无法证明远端命令执行或客户端画面渲染。协议头、调窗、心跳、回执和网络开销不参与计算。

[计量模块](src/usage.rs)按实例、预算分配、账期、任务、方向和序号预留每次写入。尚未开始就取消的操作释放额度。已经开始却无法确认结果的字节单独冻结，撤权后仍可凭原操作回执逐步确认，每字节只计一次。[回归测试](tests/usage.rs)覆盖重复通知和互相矛盾的回执。当前计数仅限本次运行，不带账户或设备标识，不用于收费。开启下方在线账户计量后，由 Server 持久保存跨角色的用量记录。

## 撤销耗时

终端与文件角色分别在本机指标入口提供 `dn7_revoke_stop_microseconds`。累计 `_bucket` 包含 100,000 微秒边界，同时提供进程启动以来的 `_count`、`_sum` 和 `_max`。计时从收到完整控制消息、应用层解码之前开始，到对应任务禁止新增业务写入为止。控制连接重建保留累计值。标签仅含数值边界或 `+Inf`。读取一致快照应等待任务结束。

只有持有匹配租约的任务才计入。等待授权的同会话连接同样会中止，不会重复统计。消息到达之前的网络时延、计量停止、租约过期和在途写入最终结算另行处理。客户端可见的关闭耗时单独记录。[混合负载验证](tools/lab/load/README.zh-CN.md)比较两种耗时，独立核对载荷字节，同时记录文件描述符、内存及 CPU。

## 共享带宽

[调度器](src/usage/pacing/mod.rs)支持显式预分配的份额。每份绑定一个账户引用和账期，含速率、突发、顺位、高速字节余额和可选的超额速率。上下行共用同一令牌桶，每次放行还受节点独立转发许可限制。速率按比特每秒计，突发按字节计，上限为获准速率 250 毫秒的传输量。给其他实例或角色分配份额之前，授权方须先拆分这些预算。

节点总带宽和突发量均按大流量 70%、交互 25%、节点自用 5% 分配，取整余量留给节点。200 Mbps 节点分别为 140、50、10 Mbps，30 Mbps 节点分别为 21、7.5、1.5 Mbps。每个实例只能使用划给它的总份额，不得为多个实例重复配置全节点额度。配置至少需要 4 字节的节点突发量。大流量预算耗尽后，合格任务继续排队。

文件和已获独立授权的私网流量使用大流量预算。此处只实现调度分类，未开放私网转发。本地联调把不超过 1 KiB 的终端请求视为交互候选，每个账号合计最多 64 KiB/s、瞬时突发 16 KiB，超出后使用大流量预算。分类阈值仍需实机压测，两类共用同一账户的上下行速率和余额。

Ultra 为优先（第一顺序），Pro 为优先（第二顺序），Free 为常规（第三顺序）。三个队列都有可调度任务时，Relay 按 4∶2∶1 轮转。同档先轮到不同账户，再在账户内选择任务。两类都有合格任务时交替放行，各自维护独立的会员轮转位置。单次最多 16 KiB，遇到剩余额度、降速边界或可用令牌不足则拆分。批量写入遇到少量补充令牌时，可在首次排队后的 10 毫秒内等待最多 4 KiB，目标受请求长度、剩余额度和桶大小限制。终端短消息仍可立即使用已积累的令牌。等待本身不预占额度。关闭任务会取消排队请求。硬停会阻止后续写入。节点已发的许可即使取消也不再发放，账户用量只计已确认载荷。

执行 `cargo test --frozen --test pacing` 可运行[联合限速和取消回归](tests/pacing.rs)。1 Mbps 和仅剩 4 KiB 高速量属于测试条件。这些模拟不代表运营商计费，也不会开通付费权益。

## 在线账户计量

本地终端和文件角色可分别接入[用量协议 V1](https://github.com/Digital-Network-7/DN7-Core/blob/b490690921df0f281dbf497d047885e68602767a8d055fadb4de848289702057/contracts/metering/v1/README.zh-CN.md)。先在 Server 注册相应角色，再在各自私有的 `admission.json` 内设置 `"online_metering": true`，启动时追加 `--metering-dir <独立目录>`。配置和启动参数必须一致，不能同时启用静态模拟份额。该模式仅供本机隔离环境使用。

[独立目录](src/metering/policy.rs)内仅允许 `metering.json`、`control-ca.der`、`control.der`、`instance.der` 和 `instance.key`。非特权用户独占目录与普通文件。固定 Server 的唯一叶证书，计量客户端单独签发，唯一公用名为 `<实例 UUID>.meter`，不得与业务身份复用密钥。Server 另行核准账户、速率和预算引用。[联调示例](tools/lab/metering_lab.py)一次生成三方配置。

| 本地字段 | 含义 |
| --- | --- |
| `control` | 127.0.0.1 上独立的非特权端口 |
| `relay_id`、`instance_id` | 与业务角色一致的节点和实例标识 |
| `node_bps`、`node_burst_bytes` | 节点总速率和突发字节，分别为正整数和十进制字符串 |
| `forwarding_bytes`、`lifetime_ms` | 本次启动的逻辑转发许可字节与有效毫秒数，分别为正十进制字符串和正整数 |

角色必须先通过专用 TLS 1.3 计量连接登记。业务获得授权后、连接 SSH 之前还需获准使用对应账户份额。列目录不申请文件正文额度。绝对时间和单调时钟共同限制有效期，续期不恢复已消耗的带宽或额度。停止通知立即约束指定份额。计量连接丢失则结束角色，禁止切回观测模式。再次启动前需要重新预配实例身份。

[控制模块](src/metering/driver.rs)每 15 秒和任务结束时上报单任务累计凭据，核对服务端精确回执。写入结果不明的部分保留预留，份额退出前可凭迟到回执逐步确认。全部任务结束后通常等待 500 毫秒便于复用，只有完整核对后才归还未用额度。正常归还后另有 250 毫秒的突发冷却时间。结算被拒会停用对应预算。

到期时立即停止转发，UTC 月界同样适用。最终报告中仍未确认的字节继续冻结在原账期。Relay 单独记录速率预留的截止时间，首次授权和延长租约时用收到回执的单调时刻加上签发的租期，取其中最晚的截止时间。这个保守上界包含回执的在途时间。250 毫秒冷却从此上界起算，迟到的用量回执不会重启冷却。较短的续租不能提前释放原有预留，迟到的续租也不能恢复转发。

新任务在等待旧账上报完成和剩余冷却结束时，仍沿用原有的 10 秒申请超时。每个任务都需要 Server 重新授权。[账期切换测试](src/metering/tests/rollover.rs)覆盖回执迟到、结算被拒和等待期间取消等情形。

节点转发预算到期时立即停止业务转发。与正常排空一样，原计量连接最多再留 10 秒上报凭据和归还额度，包含到期后才收到授权、未能开始的零字节任务。连接丢失或身份失效时立即结束收尾。Relay 丢失后 Server 保留账本，未决预留仍需另行核对。

每个份额最多跟踪 256 个任务，包括已结束但写入结果未明的任务。达到上限时，Relay 在申请授权前拒绝该份额的新任务。现有任务、迟到回执和其他账户仍可正常处理。含未知写入的份额退出时，剩余任务一起封存。若封存前有迟到回执修正了已确认的报告，整组任务继续接收证据并提交修正。

个人用量只包含已确认的业务正文。供应商实际流量、统计延迟与运营安全预留须独立核实。本地逻辑转发上限不能用来推算供应商账单或判断生产环境可以上线。

## SFTP 文件操作

[文件适配器](src/files/sftp.rs)每次接收一条已认证的 SFTP V3 子系统连接、一份文件授权和预先核准的起始目录。它逐段核对路径、目录权限和原始 UTF-8 名称。它拒绝跟随链接、截断目录或替换已有文件。目标端必须在独立的受限账户内强制隔离文件根目录，并确保没有不受信任的并发写入者。SFTP V3 的路径检查无法代替这些限制，也不能提供下载快照。

目录允许 1,024 个可见项，`.` 和 `..` 各限一次。最多隐藏 128 个上传保留名称，仅完全符合 `.dn7-upload-<任务 UUIDv4>-<随机 UUIDv4>` 格式的暂存项可使用额外扫描名额。最多扫描 1,154 个原始项。原始名称总长度与编码后的完整响应各限 256 KiB，超限时拒绝整个列表。

每块最多 32 KiB，受远程端声明的限制进一步约束。上传时先独占创建同目录临时文件，完成写入并核对长度，在支持时同步，然后关闭。远端写入、收尾校验或发布前复核失败或被取消后，该上传不能再写入、重试收尾或发布。清理仍需核实当前授权和临时文件状态。在提交意图获得确认后，通过 OpenSSH 的硬链接扩展原子创建新文件名。远端缺少该能力时拒绝上传。确认丢失时保留不确定状态，不重试、不删除目标。[回归测试](tests/sftp.rs)通过私有管道直接运行本机 OpenSSH 的 `sftp-server`，包括并发冲突、确认丢失、空文件及跨块数据。此组测试只覆盖 SFTP 层。

确认提交意图后，若目录或临时文件复核被明确拒绝，且发布请求尚未发出，可在原授权内上报失败。只有原连接仍获授权时，才可为清理重新核验被拒绝的查询。独占句柄与关闭后路径的所有者、组、权限、修改时间及大小必须一致，清理前重新核对完整路径。路径已变或丢失、归属证据不足、结果不明时禁止这项清理。SFTP V3 不提供稳定文件标识，仍要求目标目录受隔离且只有一个写入者。详见[发布与回执测试](src/files/authority/tests/publication.rs)。

Server 确认上传成功后会移除活跃任务。续租拒绝与最终回执同时到达时，Relay 停止文件操作，只核对原连接上已发出的成功报告。只有已收到且完全匹配的回执才能确认成功。回执缺失或不符时保留待核实状态，撤权和到期仍立即生效。

一项测试通过 `RLIMIT_FSIZE` 将独立 `sftp-server` 子进程的普通文件上限设为 4 KiB，分别验证达到上限后拒写和一次写入跨过上限。两种情况都不得发布临时文件或改写已有目标。临时文件长度与已确认字节不符时保留待核实。此方法无需写满磁盘，未覆盖特定文件系统的空间分配和延迟刷盘错误。

## 生产程序

执行 `cargo build --frozen --release -p dn7-relay --bin dn7-relay` 单独编译生产程序。所有模式都核验配置。除 `--unpaired` 外，各模式还需核验对应的 [TLS 身份材料](src/tls.rs)。进程测试需要以非特权用户运行。

[可执行程序](src/main.rs)在启动 Tokio 前为本进程安装 Rust panic 处理钩子。即使设置 `RUST_BACKTRACE=full`，也仅输出固定提示，不打印异常内容、位置或回溯。该钩子不捕获异常，也不改变栈展开行为。启动失败同样使用固定提示。[进程测试](tests/production.rs)覆盖错误参数和配置，断言失败时也不回显所捕获的内容。系统崩溃报告、内存转储和其他程序的输出仍需另行管控。

| 命令 | 行为 |
| --- | --- |
| `dn7-relay --check <dir>` | 加载配置和身份材料后退出，不监听端口。 |
| `dn7-relay --unpaired <dir>` | 尚未预配身份时，仅读取 `node.json`。仅在回环管理地址提供 `/livez`（200）和 `/readyz`（始终为 503）。 |
| `dn7-relay --standby <dir>` | 仅在配置的本机回环管理地址提供 HTTP 探针。`/livez` 返回 200，`/readyz` 始终返回 503，`/metrics` 提供控制连接状态和已占用的会话槽位数。 |
| `dn7-relay --local <dir>` | 领取一次性启动身份、检查独立签名器并完成控制连接后，接收已核准的本地 SSH 会话。 |
| `dn7-relay --local-files <dir>` | 在独立回环实例上处理 HTTPS 文件请求，通过单独认证的 Transfer V1 控制连接核验授权。 |
| `dn7-relay --local-routes <dir>` | 使用独立的回环实例和双向 TLS 信任配置接收 Agent 待命连接。 |
| `dn7-relay --local-networks <dir>` | 以独立 TLS 身份接收本机私网失效通知，未开放流量转发。 |

新节点可显式指定 `--unpaired`，并传入包含完整 [node.json](src/config.rs) 的目录。进程不读取密钥，不监听数据端口，不发起控制连接，也不接受额外参数。预配完成后，需用对应角色的命令重新启动。其他模式不会自动回退到 `--unpaired`。

`--check`、`--standby`、`--local` 和 `--local-files` 的目录中需要 `node.json`、`terminal.der`、`terminal.key`、`instance.der`、`instance.key` 和 `control-ca.der`。证书使用 DER，私钥使用 PKCS#8 DER。仅 `--local` 接收交互会话。文件角色使用独立的目录、实例、证书颁发机构及签名器。可按[完整工作台测试](tools/lab/README.zh-CN.md#真实-server-与-openssh)进行隔离联调。生产部署请排除测试工具和测试凭据。

本地节点还需 `instance.id`、`admission.json` 和专用的 `signer.sock`。目录由非特权服务账户独占。[配置示例](tools/lab/integrated.py)为 Server、Relay 和浏览器生成彼此独立的目录。每条授权绑定设备及版本、身份引用、本机端口、用户名、Ed25519 主机指纹、用户公钥和预算引用。SSH 适配器确认主机身份后才联系签名器，禁止回退到用户自己的 SSH 代理。此模式适用于可信预配置的单机联调，进程重启后须重新登记。动态注册、用户凭据交付和公网主机接入仍需单独开发。

## 文件角色

[文件服务](src/files/service.rs)核对目标、来源、路径、方法、独立票据和上传的确切长度。每次请求单独建立 HTTPS 连接，拒绝账号 Cookie、范围请求、压缩和分块编码的请求体。只接受配置指定的浏览器来源。文件名、目录名及内容均不进入请求网址。共用的监听程序沿用 `terminal` 配置项和证书文件名，在文件角色中用于独立 HTTPS 入口。

私有的 `files.json` 和 `admission.json` 内的设备一一对应，额外限定身份版本、获准的绝对起始目录、根引用、允许的操作及文件内容字节上限。[本地预配示例](tools/lab/file_lab.py)同次生成配套的 Server 和 Relay 配置。[预配一致性校验](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/README.zh-CN.md#本地文件预配)绑定获批端点、账户预算、SSH 参数、本地根目录、公钥和操作，两端独立核对同一引用。校验值用于识别意外差异，预配程序和文件仍需可信。终端角色拒绝包含文件策略的目录。Relay 在 SSH 登录前先确认初始传输状态，逐次核对进度回执，得到完整长度的提交意图确认后才能发布。租约过期、控制连接断开、撤销授权或丢失进度确认均会阻止后续文件读写。提交意图生效后丢失响应可能导致结果待确认。

文件角色在独立的本机指标入口提供 `dn7_file_slots_used` 和分方向的载荷计数。上传按 SFTP 成功确认的写入量计数，下载按成功写入客户端传输层的字节计数。目标文件已存在时，内容可能已经传输但未能发布。关闭终端保留独立授权的文件任务。[文件联调](tools/lab/README.zh-CN.md#文件工作台)覆盖这些场景。本地模式的计数按进程独立维护，跨角色份额与持久计费仍需另行验证。

## Agent 待命

[待命协议 V1](https://github.com/Digital-Network-7/DN7-Core/blob/da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e/contracts/route/v1/README.zh-CN.md) 用于确认设备本次分配的路由可达。Agent 先请求 Server，再一次性连接获准的 Relay。[Relay](src/routes/mod.rs) 核验客户端证书、对端 ID、Relay ID 和实例 ID，通过当前控制连接向 Server 在线核销票据，再把挑战值交给 Agent。Server 仍须在原 Agent 连接上确认凭据。此后待命连接只允许 ping、pong 和关闭帧。该角色不提供终端、文件访问或转发能力。

[待命配置](src/routes/policy.rs) 放在非特权服务账户私有的独立目录下。文件须为该账户独占的普通文件，且各自只有一个硬链接。每次启动前重新预配，领取身份后生成 `instance.claimed`。保留旧目录可供排查，禁止复用启动身份。

- `routes.json` 包含 `relay_id`、`instance_id`，互不相同的 `control`、`standby`、`admin` 三个 `127.0.0.1` 非特权端口地址，`max_standby` 为 1–128，`peers` 为 1–256 项。每项将 `peer_id` 和名为 `<peer_id>.der` 的 `certificate` 文件绑定。
- 控制端需要 `control-ca.der`、固定的 Server 叶证书 `control.der`、`instance.der` 和 `instance.key`。待命端需要独立的 `standby-ca.der`、`standby.der`、`standby.key` 及各对端固定的证书。各角色必须使用独立密钥。预配时额外核对客户端通用名 `<instance_id>.instance` 或 `<peer_id>.peer`。
- 每次续期从发出请求时计时。超期、撤销、控制连接断开、未按时收到匹配的 pong、对端离线或排空均结束待命。必要的断线通知发送失败时关闭本代控制连接。新连接不得沿用旧票据与挑战值。

私有管理端口提供 `/livez`、`/readyz` 和 `/metrics`。`dn7_standby_slots_used` 包含握手中的连接，已确认待命状态以 Server 为准。执行 `cargo test --frozen -p dn7-relay --test routes` 可运行[进程级双向 TLS 测试](tests/routes.rs)，执行 `cargo test --frozen -p dn7-relay --lib routes::` 可运行[虚拟时钟回归](src/routes/tests.rs)。

## 私网通知

可选的本机接收程序主动连接固定的 Server 回环地址，使用 TLS 1.3。配置文件 `network.json` 含 `control` 和 `carrier`，后者包含 `relay_id`、`instance_id` 和 `region`。同一私有目录只放配置和 `instance.der`、`instance.key`、`control-ca.der`、`control.der`。各角色使用独立密钥，客户端证书通用名为 `<instance_id>.network`。混用目录、多余文件及身份不符均会被拒绝。

每次连接从空状态开始，按[私网控制 V1](https://github.com/Digital-Network-7/DN7-Core/blob/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/contracts/network/v1/README.zh-CN.md) 逐网应用新版本。相同版本和内容可重复回执，倒退或冲突时断开。每连接最多留存 65,536 个私网的版本记录，含撤销标记。容量用尽时中断连接，避免丢失已有记录。该内存边界与设备数无关。重连时须重新同步。本角色没有成员密钥、数据监听或转发授权。可运行[四进程联调](https://github.com/Digital-Network-7/DN7-Agent/blob/main/tools/local/README.zh-CN.md#私网通知)验证。

## 相关项目

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server/blob/main/README.zh-CN.md) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp/blob/main/README.zh-CN.md) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp/blob/main/README.zh-CN.md)

[查看全部项目](https://github.com/Digital-Network-7/.github/blob/main/profile/README.zh-CN.md) · [提交问题或建议](https://github.com/Digital-Network-7/DN7-Relay/issues)
