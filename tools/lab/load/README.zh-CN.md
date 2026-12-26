# 终端与 SFTP 混合负载验证

[English](README.md) · **简体中文** · [本机联调](../README.zh-CN.md)

验证工具每次创建全新的本机工作区，复用联调环境的 Server、独立的终端和文件 Relay、两个签名进程与受限 OpenSSH 目标。一个合成账户正常完成登录，创建一条身份和一台设备，每次操作单独申请授权。所有终端只执行夹具内固定的程序。所有监听都使用 `127.0.0.1` 上的动态端口。工具不接受外部目标、真实账户、任意命令或代理参数。

## 复现方法

使用普通 macOS 或 Linux 账户，准备本地 OpenSSH 服务端、SFTP 服务端、ssh-agent、ssh-add、ssh-keygen、Python 3.9+、Node.js 24、npm、ps，以及 macOS 的 lsof 或 Linux 的 procfs。使用受信任的同级工作副本构建 Release 二进制，提前准备并核验 Core 锁和 Cargo 缓存。npm 按锁文件安装，禁用依赖脚本。已准备缓存时可加 `--offline`。

```sh
# 在 DN7-Relay 根目录执行
sh scripts/core.sh check
cargo build --frozen --release --workspace --bins
(cd ../DN7-Server && sh scripts/core.sh check && cargo build --frozen --release)
npm ci --prefix tools/lab/load --ignore-scripts --no-fund --no-audit
python3 -B tools/lab/load/test_local.py

bin=../DN7-Server/target/release/dn7-server
python3 -B tools/lab/load/run.py --server "$bin" --profile smoke
python3 -B tools/lab/load/run.py --server "$bin" --profile steps --mbps 30
python3 -B tools/lab/load/run.py --server "$bin" --profile steps --mbps 200
python3 -B tools/lab/load/run.py --server "$bin" --profile hold --mbps 30 --terminals 32 --minutes 30
python3 -B tools/lab/load/run.py --server "$bin" --profile hold --mbps 30 --terminals 32 --minutes 120
```

可通过 `--bin-dir` 指定同时包含 `lab-init` 和 `dn7-relay` 的本机目录。请逐次运行，各档使用独立进程、短期授权、证书和私有临时目录。测试只使用自身创建的工作区。夹具限制 SSH 程序和 SFTP 请求，SFTP 起始目录本身不提供操作系统级隔离。

| 模式 | 负载 |
| --- | --- |
| `smoke` | 1 和 8 个并发终端，每档同时上传和下载各一个文件，另做 4 次串行开关。 |
| `steps` | 1、8、16、32 个并发终端，每档一组双向文件传输，另做 100 次串行开关。 |
| `hold` | 从 1、8、16、32 个终端中选择一档，连接就绪后保持 1–120 分钟。每 5 秒探测一次，每 30 秒做一组双向文件传输。错过完整探测周期即中止。 |

每次先测单终端基线。按顺序建立各终端，测量维持并发会话的能力。突发接入上限和浏览器连接上限需要单独测量。Server 的鉴权、SSH 限制、终端上限和账户会员等级保持原样。专用文件角色的并发上限收紧到两个槽位。

## 验证本地准入

按上述步骤准备环境后运行 `python3 -B tools/lab/load/admission.py --bin-dir target/release --server "$bin"`。测试分别在终端和文件任务运行时发起排空，另测耗尽最后一份转发许可。回环环境下，观察一秒内对应能力是否消失，再检查新建返回 503，原任务、另一项服务及计量能否正常收尾。一秒仅是测试观察窗口。

只在主动选用旧版对端时使用 `--expect-baseline`。该模式要求旧版仍返回 201，核对目标后撤销未使用的票。

## 指标含义

- 标准输出为逐行 JSON，请与诊断输出分开。仅当末行出现 `complete` 且退出码为 0 时本轮才算完成。授权失败、响应异常、少回显、异常关闭、未观察到文件并发、文件内容不符或计量不平都会中止。结果未知的写入不会自动重试。
- `opens_ms` 从向 Server 申请终端开始，到校验初始尺寸和首个提示符为止。`echo_ms` 记录每个连接发送固定 `help` 后，收到完整正文和下一个终端提示符的用时，包含真实本机链路和测试客户端的事件循环。输出按原始字节累计回执。每轮所有终端同时发起探测。
- `mixed_echo_ms` 只计入开始时观察到两个文件槽位均在使用，且从开始到结束完全落在两个 HTTPS 请求区间内的探测。`file_overlap_ms` 是两个请求的重叠时长。每组上传和下载使用独立生成的文件，两端逐字节验证，另核对 Transfer V1 状态和 Relay 计数。
- 百分位按单次观测排序取最近秩，`p100` 为最大值。`p95_delta_ms` 为该档回显 p95 减去单终端 20 次探测的基线。功能流程完成与 `delta_le_100ms` 分开判断。样本较少时百分位精度有限。
- `revoke_e2e_ms` 从发送已授权的 Server DELETE 到客户端校验撤销事件、正常 WebSocket 关闭并返回进程间回执为止。这个值包含接口、控制链路、传输及本机调度。
- `local_revoke.measured` 单独计量 Relay 读到一条完整控制消息到匹配的终端任务禁止新写入的时间。排除到达 Relay 之前的网络时延、其他停机原因和在途写入的完成时间。`p99_upper_us` 取第 99 百分位所在桶的上界与实测最大值两者中的较小者，单位为微秒。`above_100ms` 统计严格超过 100,000 微秒的样本。每次终端撤销都必须匹配一条观测。计数不符、桶缺失或桶之间矛盾会导致验证失败。
- `sample` 按进程记录 RSS（KiB）、打开的数字文件描述符数量和累计 CPU 秒，CPU 精度取决于 ps。观察到双文件槽位占用时触发混合采样。离散采样可能漏掉短峰值。`sampled_relay_peak` 每次只合计两个 Relay 角色再取最大值，另列 Server，排除驱动、签名进程和 OpenSSH。两 Relay 的 RSS 合计达到 768 MiB 即停止，任一角色结束时比基线多 2 个以上描述符也会报错。内存是否回落需结合完整样本判断。
- 软件限速拆为终端 1 Mbps 和文件 29 或 199 Mbps。每个角色独立拥有 250 毫秒突发容量。模拟预算有效期取 40 分钟与保持时长加 10 分钟中的较大值。保持时长不超过 60 分钟分配 2 GiB，更长时分配 4 GiB。30 Mbps 档每个方向传 2 MiB + 17 字节，200 Mbps 档每个方向传 8 MiB + 17 字节。软件调度和应用层计量可以据此验证。真实线路吞吐、持续饱和、生产计费和 2 核 2 GiB 主机表现需另行验收。每组的两个文件均保留到本轮清理。连续两小时的 30 Mbps 和 200 Mbps 测试分别至少预留 2 GiB 和 5 GiB 可用空间，并给其他进程留出余量。

## 参考构建

[本机结果](RESULTS.zh-CN.md)中的初次阶梯和半小时测试使用以下版本组合。历史版本请单独构建。仅在复现尚未支持内部撤销统计的旧版时给本工具加 `--legacy-counters`。该参数仅在整组统计都缺失时输出 `measured: null`，部分缺失仍报错。当前构建请省略该参数。

| 项目 | 源码提交 |
| --- | --- |
| DN7-Relay | `98e3100e25dd75219cb17dffa75fd399b8f5cc75fee5b4320466458563639350` |
| DN7-Server | `503b5f2bbb0435c06635a3cf8cf2c0e68fbb4d89b22e609e10d031e5a9059cb4` |
| DN7-Core | `da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e` |
