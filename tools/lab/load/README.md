# Mixed terminal and SFTP capacity lab

**English** · [简体中文](README.zh-CN.md) · [Integration lab](../README.md)

Measure authorized sessions in a new, private loopback workspace. The Python driver reuses the integration lab's Server, two independent Relay roles, SSH signing agents and OpenSSH fixture. One synthetic account authenticates normally, creates one identity and one device, and obtains a fresh ticket for each operation. Every terminal runs only the fixture's fixed program. All listeners use dynamic ports on `127.0.0.1`. There is no remote target, account, shell command or proxy option.

## Reproduce

Use an unprivileged macOS or Linux account with an available local OpenSSH server, SFTP server, ssh-agent, ssh-add, ssh-keygen, Python 3.9+, Node.js 24, npm, ps and either macOS lsof or Linux procfs. Use trusted local release binaries from sibling checkouts with verified Core locks and cached Cargo dependencies. The npm command uses the lockfile and disables package scripts. Add `--offline` for a prepared npm cache.

```sh
# Run these commands from DN7-Relay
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

Use `--bin-dir` to point at a different local directory containing both `lab-init` and `dn7-relay`. Run one profile at a time. Each command owns its processes, short-lived authorities, certificates and private temporary directories. The load stage only uses the workspace it created. The test fixture restricts the SSH program and SFTP requests. Its SFTP starting directory does not provide an OS sandbox.

| Profile | Workload |
| --- | --- |
| `smoke` | One and eight concurrent PTYs, a simultaneous upload and download at each level, four serial open/close cycles. |
| `steps` | One, eight, sixteen and thirty-two concurrent PTYs, one upload/download pair at each level and 100 serial open/close cycles. |
| `hold` | Select 1, 8, 16 or 32 PTYs for 1–120 minutes after connection. Probe every 5 seconds and add a pair every 30 seconds. Missing a full probe interval fails the run. |

Each run measures a fresh single-terminal baseline before the requested profile. PTYs open in sequence to focus on maintained capacity. The runs do not measure burst admission or a browser's connection limits. The harness does not modify Server authorization, SSH limits, the terminal ceiling or the account tier. The private file role's ceiling is reduced to two slots.

## Check local admission

With the same prerequisites, run `python3 -B tools/lab/load/admission.py --bin-dir target/release --server "$bin"`. The disposable test drains each Relay during an active task and separately spends its last permit. Within a one-second loopback observation window, expect no capabilities and a 503 for a fresh creation. Verify the original task, the other service and final metering. The observation window is a test bound, not a network latency guarantee.

Use `--expect-baseline` only with a deliberately selected legacy peer. It requires the old 201 result and checks the destination before cancelling that unused ticket.

## Read the observations

- Standard output contains one JSON object per line. Keep stdout separate from diagnostics. A run is complete only with a final `complete` event and a zero exit status. Any failed authorization, malformed response, missing echo, unexpected close, missing overlap, file mismatch or unreconciled usage stops the run. There are no automatic retries of uncertain writes.
- `opens_ms` spans the authorized session POST through the validated terminal dimensions and first prompt. `echo_ms` spans a fixed `help` send through the entire matching reply and next PTY prompt on each socket. It includes the real loopback services and the test client event loop. Binary output is acknowledged cumulatively. A probe launches one operation per PTY concurrently.
- `mixed_echo_ms` is the subset for which the file role reported both slots in use at entry and the whole probe fell inside both HTTPS request intervals. `file_overlap_ms` measures the intersection of these intervals. Each pair has opposite directions and distinct generated files. Downloads and published uploads are compared byte for byte. Transfer V1 status and Relay counters are checked independently.
- Percentiles use nearest rank over individual observations. `p100` is the maximum. `p95_delta_ms` subtracts the 20-probe single-terminal baseline from the stage p95. Read `delta_le_100ms` separately from functional completion. Small sample counts limit percentile precision.
- `revoke_e2e_ms` starts before the authenticated Server DELETE and ends after the client validates the revoked event, normal WebSocket closure and private process reply. It includes API, control link, transport and local scheduling.
- `local_revoke.measured` covers the matched terminal owner's processing from receipt of a complete control message through the point where new writes are blocked. It excludes network delivery to Relay, unrelated stops and completion of writes already in flight. `p99_upper_us` is the smaller of the nearest-rank bucket ceiling and the observed maximum, in microseconds. `above_100ms` counts samples strictly above 100,000 µs. The driver checks that every issued terminal revocation was counted. A missing or inconsistent bucket fails the run.
- `sample` records each role's RSS in KiB, numeric open descriptors and cumulative process CPU seconds. CPU precision depends on ps. The simultaneous file snapshot is requested when both file slots are observed. Sampling can miss brief peaks. `sampled_relay_peak` sums the two Relay roles at each observation and keeps the maximum, excluding Server, drivers, signer and OpenSSH. The harness stops at 768 MiB combined Relay RSS. A final rise over two descriptors in either role also fails the run. Check the full recovery series for retained memory.
- The simulated aggregate rate is split into 1 Mbps for terminals and 29 or 199 Mbps for files. Each role has a separate 250 ms burst and an independent test budget. Its lifetime is 40 minutes or the requested hold plus 10 minutes, whichever is longer. Each role receives 2 GiB for up to 60 minutes and 4 GiB for longer runs. Each direction moves 2 MiB + 17 bytes at the 30 Mbps setting or 8 MiB + 17 bytes at 200 Mbps. The profiles exercise software pacing and application accounting. Hardware limits, continuous saturation and provider billing each require separate verification. The fixture retains both generated files per pair until cleanup. Allow at least 2 GiB of available space for a two-hour run at 30 Mbps and 5 GiB at 200 Mbps, with extra room for other processes.

## Reference build

The original staircase and thirty-minute measurements in [local observations](RESULTS.md) use this source combination. Build the historical sources separately and run this driver with `--legacy-counters` for revisions that predate local timing. In that mode absent metrics produce `measured: null`. A partial set still fails. Omit this flag for current builds.

| Component | Source revision |
| --- | --- |
| DN7-Relay | `98e3100e25dd75219cb17dffa75fd399b8f5cc75fee5b4320466458563639350` |
| DN7-Server | `503b5f2bbb0435c06635a3cf8cf2c0e68fbb4d89b22e609e10d031e5a9059cb4` |
| DN7-Core | `da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e` |
