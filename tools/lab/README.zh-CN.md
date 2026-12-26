# DN7 Relay 本地联调

[English](README.md) · **简体中文** · [构建说明](../../README.zh-CN.md#构建与测试)

测试包在 `127.0.0.1` 上验证 Core V1 授权流程。[模拟目标](src/sim.rs) 只记录操作次数，无需 SSH 服务器或浏览器。

## 验证真实 SSH 终端

以非特权本机账户运行，需安装 Python 3.9 以上、`ssh-keygen` 及 `sshd`。准备 Core 和 Cargo 依赖后，在仓库根目录执行以下命令。

```sh
sh scripts/core.sh check
cargo build --frozen -p dn7-relay-lab --bins --target-dir target
python3 tools/lab/openssh.py --check
```

[启动脚本](openssh.py)选用可用的回环端口，生成临时 Ed25519 主机密钥和测试密钥，预先固定主机指纹，启动独立的 OpenSSH 进程。系统 SSH 配置保持不变。这个 PTY 仅能运行固定的测试程序，禁用转发、用户启动钩子和密码登录。测试核对 `stty size` 先后为 43 × 137 和 27 × 91，并验证拆分的 UTF-8、ANSI、Ctrl+C 与退出码 7。两种登录方式由[独立进程内 SSH 测试](../../tests/ssh.rs)覆盖。

与浏览器联调时执行 `python3 tools/lab/openssh.py --web`。该模式使用下文默认端口，Origin 必须为 `https://localhost:5173`，输出的临时目录供本地开发代理使用。API 令牌保留在代理端，仅在临时浏览器会话中信任测试证书。受限程序支持 `help`、`stty size`、`unicode`、`wait`、`output` 和 `exit`。在启动脚本所在终端按 Ctrl+C 停止服务并清理测试密钥。

## 运行一次

准备好 Core 和 Cargo 依赖并安装 `curl` 后，在**仓库根目录**执行下方整段命令。脚本等待中继就绪后运行客户端，结束时停止两个服务并清理私有目录。

```sh
sh <<'LAB'
set -eu
umask 077
sh scripts/core.sh check
cargo build --frozen -p dn7-relay-lab --bins --target-dir target

work=$(mktemp -d)
dir="$work/node"
relay=
authority=
cleanup() {
    for pid in "$relay" "$authority"; do
        [ -n "$pid" ] || continue
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

target/debug/lab-init "$dir"
target/debug/lab-authority "$dir" &
authority=$!
target/debug/lab-relay "$dir" &
relay=$!
curl -q --noproxy '*' --fail --silent --max-time 2 \
    --retry-connrefused --retry 10 --retry-delay 1 \
    --output /dev/null http://127.0.0.1:19090/readyz
target/debug/lab-smoke "$dir"
LAB
```

客户端验证成功后输出两行。

```text
session.ready 137x43 window=262144
session.closed revoked
```

`lab-init` 创建权限为 `0700` 的**新目录**，文件权限为 `0600`。它用独立的 Web 和控制面信任根签发 24 小时有效的证书，丢弃两把 CA 私钥，并写入随机 API 令牌。三个进程的唯一参数都是这份目录。请妥善保管目录，避免打印令牌、会话票据或密钥，也不要将测试根证书安装到系统信任库。

## 联调流程

| 进程 | 职责与默认端点 |
| --- | --- |
| `lab-authority` | 在 19443 提供 HTTPS API，在 18443 的 `/relay/v1/control` 接受双向 TLS 认证的 WSS 控制连接。 |
| `lab-relay` | 主动连接授权服务，在 17443 的 `/ws/v1/terminal` 接受 WSS 连接，并在 19090 提供 HTTP 探针。终端请求的 Origin 必须与 `https://127.0.0.1:19443` 完全匹配。 |
| `lab-smoke` | 申请票据，通过 WSS 附接会话，核对终端尺寸和 262144 字节的输出窗口，撤销授权并检查关闭原因。 |

[测试客户端](src/bin/lab-smoke.rs) 将 [Core 示例请求](https://github.com/Digital-Network-7/DN7-Core/blob/v0.1.0-rc.1/contracts/v1/fixtures/valid/request/create.json) 发到 `POST /api/v1/sessions`，通过 `DELETE /api/v1/sessions/{id}` 撤销授权。[测试 API](src/api.rs) 要求 Bearer 认证。创建响应丢失时，可用原始请求体和 `Idempotency-Key` 调用 `POST /api/v1/sessions/status` 查询状态。替换尚未兑换的票据时，向 `POST /api/v1/sessions/replace` 发送相同的请求，并附上当前的 `X-Ticket-Generation`。

如果中继未就绪，请检查四个端口是否可用。中继的启动身份只能使用一次，即使进程崩溃也不能复用。重新执行整段命令即可生成新凭据。需要自动选择端口时，可运行 `cargo test --frozen -p dn7-relay-lab --test processes`。

## 真实 Server 与 OpenSSH

在 macOS 或 Linux 使用非特权账户，准备 Python 3、OpenSSH 服务端、ssh-agent、ssh-add 和 ssh-keygen。按[服务端构建说明](https://github.com/Digital-Network-7/DN7-Server/blob/main/README.zh-CN.md#启动)准备同级目录中的 Server 仓库和两边的 Core 依赖。在 Relay 仓库执行以下命令。

```sh
cargo build --workspace --bins --frozen
(cd ../DN7-Server && cargo build --frozen)
python3 -B tools/lab/integrated.py --check --server ../DN7-Server/target/debug/dn7-server
```

测试创建临时数据库和真实账户，经接口保存身份、设备，按对应策略重启 Server，启动独立签名器，再经真实 Relay 进程连接受限的 OpenSSH 终端。验证初始尺寸、调整窗口、中文、ANSI、Ctrl+C、退出码和注销。临时用户私钥载入专用签名器后即从磁盘移除，不修改系统信任库、用户 SSH 配置或现有代理。会话签发结果通过管道传给 WSS 客户端。Server 与 Relay 之间仅传递控制消息。

去掉 `--check` 后，可以配合 `https://localhost:5173` 的 WebApp 使用，代理指向 `127.0.0.1:18700`。Relay 使用 17443、18443 和 19090 端口。启动器输出供浏览器测试使用的 `DN7_TEST_DIR` 私有目录，其中包含临时的 `account.json` 和 `terminal.der`。禁止将口令、证书及票据写入日志或提交到仓库。按 Ctrl+C 停止，临时数据库和身份随之清理。修改已授权设备或身份后，需重启整套夹具以恢复准入。

## 文件工作台

需要支持文件预配核验的 DN7 Server，[CI 指定的兼容版本](https://github.com/Digital-Network-7/DN7-Server/tree/c28f93b3ed4eafa009d49ff7afd836efd4c34ce719746cf247e05bc4f897e2fc)已实现该接口。测试会依次修改文件根、操作集合、字节上限、用户名和预算引用，核对 Relay 在领取启动身份前拒绝错误配置。以下命令额外启动独立认证的文件角色，配置专用 HTTPS 入口、隔离的 SSH 签名器和一项本地 OpenSSH 审批。请在可信机器上使用非特权账户，提前安装 `sftp-server`。

```sh
python3 -B tools/lab/integrated.py --check --files --server ../DN7-Server/target/debug/dn7-server
```

[文件检查](file_lab.py)逐字节比对空文件、65,537 字节文件和超过 4 MiB 的文件。另行检查中文文件名、字面百分号、并发同名上传、票据重放、错误来源、符号链接、断传、主动取消与注销。测试还在上传中间创建并关闭真实 PTY，分别核对两种角色的流量。加上 `--long-run` 可让一项上传持续超过一分钟，验证续租并确认另一张未使用的票据已过期。

手动使用时去掉 `--check`。文件角色额外使用 17445、18445 和 19091 端口。测试目录包含 `transfer.der`、`transfer-ca.der`，`account.json` 增加 `transfer_origin`。只在临时浏览器配置中信任证书。所有服务限回环接口。

强制命令只允许运行固定终端程序和指定的一组 OpenSSH SFTP 请求。起始目录为私有临时目录。OpenSSH 的 `-d` 只设定起点，不提供文件系统隔离。应妥善保护临时凭据。实际部署需要目标端强制隔离账户和目录，防止未经授权的并发修改。

断传可能留下 `.dn7-upload-<任务 UUID>-<随机值>` 格式的隐藏暂存项。任务前缀用于辅助核对残留文件，单凭文件名不能授权删除。撤销后不会重新登录或在后台清理。仅联调程序退出时回收自行创建的临时目录。

## 在真实 PTY 和文件任务中验证限速

```sh
python3 -B tools/lab/integrated.py --check --files --paced --server ../DN7-Server/target/debug/dn7-server
python3 -B tools/lab/integrated.py --check --files --limit-check --server ../DN7-Server/target/debug/dn7-server
python3 -B tools/lab/integrated.py --check --files --limit-check download --server ../DN7-Server/target/debug/dn7-server
```

`--limit-check` 在不允许超额的情况下分别验证上传中和上传前额度耗尽。下载场景核对部分响应的精确内容、空文件成功、非空文件没有可用额度时首个响应为 JSON 503。两个场景均核查 Relay 计量与 Server 确认字节数。仅在原连接仍持有有效权限时移除该次上传的私有临时文件。撤权、过期或进度确认不明时不得通过重新连接清理。

[测试程序](pacing_lab.py)把一份合计 30 Mbps 的模拟许可拆为两份独立的速率和突发份额。终端分配 1 Mbps 和 4 字节高速量，文件分配 29 Mbps 和 4,096 字节高速量。测试中特意降低超额速率和突发值，使单条终端输入和单个文件块都需要分段写入。用量核对包括两份高速计数、节点剩余许可、双向实际写入量与总耗时下界。加上 `--long-run` 可跨过首个租期。这里的速率、时长与额度仅用于测试。

在每个角色私有的 `admission.json` 中可以添加 `budget_simulation` 对象，包含单调时钟计时的本次有效时长、账期、节点速率、突发字节数、转发许可和各已授权预算引用对应的份额。重复、无对应绑定、非法速率、非对象配置与显式空值都在领取启动身份前被拒。省略此字段时，隔离工作台只观测用量。真实在线授权与供应商账单仍需独立验证。

## 两个角色共享同一账户额度

先编译[指定的 Server 版本](https://github.com/Digital-Network-7/DN7-Server/tree/c28f93b3ed4eafa009d49ff7afd836efd4c34ce719746cf247e05bc4f897e2fc)，使用其本机调试程序。临时证书仅由本次联调进程信任。自动检查使用动态回环端口。

```sh
cargo build --workspace --bins --frozen
server=../DN7-Server/target/debug/dn7-server
python3 -B tools/lab/integrated.py --check --files --metered --server "$server"
python3 -B tools/lab/integrated.py --check --files --metered --long-run --server "$server"
python3 -B tools/lab/integrated.py --check --files --metered --meter-loss --server "$server"
```

[联调程序](metering_lab.py)有意设置极小的合成月度额度 4,100 字节与超额限速。终端最多预留 4 字节，文件角色最多预留 4,096 字节。两份速率高速合计 10 Mbps，降速后合计 8 Mbps。这些参数只用于覆盖边界，不定义实际套餐。

第一组检查配置遗漏、预配差异、列目录不扣量、上传暂停时并行 PTY、后续下载、并发创建、取消，以及两个角色计数与账户接口的逐字节一致性。长测还核对传输中的两次账户快照，并跨过初始租约。最后一组只中断本次测试启动的临时 Server 子进程，验证两个计量角色停止后，在同一临时数据库以维护模式重启仍保留预留。传输未完成时不能擅自发布文件、假定字节已经送达或在撤权后删除文件。

若需联调 WebApp，可在前述隔离浏览器流程加入 `--files --metered`，省略 `--check`。额外占用回环端口 18447。请勿对个人浏览器配置运行自动测试。

## 供应商额度、排空与硬停

```sh
python3 -B tools/lab/integrated.py --check --files --metered --node-budget --server "$server"
```

[节点测试](node_budget_lab.py)预配临时独立管理员和[指定版本的 Server 策略](https://github.com/Digital-Network-7/DN7-Server/blob/c28f93b3ed4eafa009d49ff7afd836efd4c34ce719746cf247e05bc4f897e2fc/docs/node-budget.zh-CN.md)，不连接真实供应商。两个角色共用一份合成物理额度。仅提交新快照不能恢复节点。排空时拒绝新签发、撤销未用票，允许原上传在首次截止前完成。验证截止时锁停，提交新证据并明确恢复后，凭新授权下载并核对原始内容。

第二次上传在请求体未传完时触及硬线。业务撤销与计量停用经独立连接发送。测试核对先收到的信号对应的 HTTP 状态和错误码、任务失败、待清理归属、个人用量精确值与未发布文件，管理连接仍可用。

## 容量与资源回收

[混合负载工具](load/README.zh-CN.md)使用独立的 Server 与两个本地 Relay 进程，同时运行 1 至 32 个固定程序终端和双向 SFTP 传输。选择测试档位前请阅读[实测结果和局限](load/RESULTS.zh-CN.md)。

## 所有者确认及撤回 SSH 主机密钥

使用[支持复核的 Server](https://github.com/Digital-Network-7/DN7-Server/blob/3b55d1f90dde8b152de7ce9f72a14bb639e17f2aaee6f65b863a606f87c8793e/docs/host-keys.zh-CN.md) 与 Node 24。[复核测试](host_key_lab.py)将提议指纹与隔离环境本次生成的密钥比对。确认前两种角色都必须拒绝签发。测试也覆盖旧版本、目标不符和撤回后的再次确认。

```sh
npm ci --prefix tools/lab/load --ignore-scripts --no-audit --no-fund
python3 -B tools/lab/integrated.py --check --files --host-keys --server "$server"
python3 -B tools/lab/integrated.py --check --files --host-keys --metered --server "$server"
```

在终端交互中、上传只传了一部分时撤回一次，要求关闭终端并阻止文件发布。仅允许保留能按任务标识归属的暂存文件。测试继续核对未用票失效、资源释放和重新确认后的新授权。启用在线计量时，额外核对双向净载荷字节数与预留归零。

浏览器联调时去掉 `--check`。临时浏览器环境从本次生成的密钥独立取得预期指纹，写入私有账号文件。实际使用时需要从独立可信来源确认指纹。
