<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Relay</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

DN7 Relay handles the DN7 data plane. The local environment supports the Core V1 authorization lifecycle and an interactive SSH terminal with bounded input, output credit, window changes, cancellation and exit status.

The [lab](tools/lab/README.md) uses an isolated authority on HTTPS and a mutually authenticated WSS control channel. Run either the simulated target for deterministic faults or a real loopback OpenSSH PTY with a restricted test program. The [SSH adapter](src/ssh.rs) validates the host key before requesting an identity. The [local node](src/managed.rs) accepts only pre-approved loopback targets with an independent DN7 Server. Public admission remains disabled.

Run `dn7-relay --verify-server DIR` for a [private one-shot identity check](https://github.com/Digital-Network-7/DN7-Server/blob/main/README.md#relay-identity-preflight) against the matching Server command. This checks a dedicated TLS 1.3 connection and exits. It cannot sign in as a business role, install an identity or start a session.

## Build and test

On macOS or Linux, install [rustup](https://rustup.rs/), a C toolchain, Python 3 for the local test fixtures, OpenSSH server tools including `sftp-server` and Git with SHA-256 repository support. [rust-toolchain.toml](rust-toolchain.toml) selects Rust 1.100.1. The minimum supported version is 1.96.0.

Run these commands from the repository root with network access on first setup.

```sh
sh scripts/core.sh prepare
cargo fetch --locked
```

[core.lock](core.lock) pins the [DN7 Core v0.1.0-rc.1](https://github.com/Digital-Network-7/DN7-Core/tree/v0.1.0-rc.1) terminal baseline, the [Route V1 revision](https://github.com/Digital-Network-7/DN7-Core/tree/da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e/contracts/route/v1) and the [Transfer V1 revision](https://github.com/Digital-Network-7/DN7-Core/tree/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9). `prepare` checks the annotated tag, full SHA-256 commit IDs, ancestry on main and unchanged terminal contracts and shared types. It checks [Metering V1](https://github.com/Digital-Network-7/DN7-Core/tree/b490690921df0f281dbf497d047885e68602767a8d055fadb4de848289702057/contracts/metering/v1) against the frozen file, Agent and route definitions. [Shared policy](https://github.com/Digital-Network-7/DN7-Core/tree/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/crates/dn7-policy) is pinned independently. Setup creates `.deps/DN7-Core-2d01779f8bf4` only if absent, leaving older dependencies intact. The Cargo manifest selects a versioned path. Both binaries use the verified directory for compile-time fixtures. [Cargo.lock](Cargo.lock) alone cannot verify the Core revision.

With the toolchain and dependencies cached, these checks run offline. The process tests need permission to open local loopback sockets.

```sh
sh scripts/core.sh check
cargo check --workspace --all-targets --frozen
cargo test --workspace --frozen
```

[Cargo builds](build.rs) also run the offline check when the lock, script or Core tree changes. `check` rejects a missing checkout, mismatched tag or HEAD, and local changes including untracked and ignored files. It preserves existing files. Run `sh scripts/test-core.sh` to exercise these failures against a temporary local mirror. [CI](.github/workflows/ci.yml) covers both operating systems and toolchains.

## Run the authorization test

```sh
cargo test --frozen -p dn7-relay-lab --test processes
```

The [process test](tools/lab/tests/processes.rs) picks loopback ports, creates disposable credentials and verifies that a 137 × 43 session reaches `ready` and closes on revocation. See the [lab guide](tools/lab/README.md) to run the three programs yourself.

## Connection draining

[Relay admission V1](https://github.com/Digital-Network-7/DN7-Core/tree/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/contracts/admission/v1) is negotiated separately on the terminal and file control channels. A participating Relay sends its initial status before serving control RPCs, refreshes readiness every five seconds and signals a stop on drain or when it issues its last forwarding permit. The last write can still complete under the original deadline. During a stop or after 15 seconds without fresh readiness, Server withholds new capabilities, tickets and redemptions. A stop persists for the life of that connection. Reconnects recheck local state. Upgrade both ends to get this behavior. Legacy connections keep local limits but may still issue unusable tickets.

The public TCP listener for terminals, file transfers or Agent standby pauses new accepts on transient `accept` errors. Delays start at 10 ms for connection errors or 100 ms for resource pressure, doubling up to one second. Existing work, deadlines and drain signals remain active. A hard error or another failure after 40 waits or 30 seconds of consecutive failures still stops the service. Private HTTP probes keep their own listener behavior.

Check descriptor and memory usage if `listener retry scheduled` recurs. The listener warns at most once every 15 seconds and logs `listener recovered` on the next successful accept after a warning. Queued handshakes can still fill all available slots after recovery. The existing admission limit continues to reject excess connections.

A running relay with an explicit policy stops admission on SIGTERM or Ctrl+C. The private ready probe then returns 503, the drain metric becomes 1, and pending setups stop. Established sessions remain subject to revocations and their lease deadlines throughout the grace period, at most five minutes. A second signal ends the grace period. The final close and state report have at most five additional seconds. No terminal bytes can be forwarded during this cleanup.

When a terminal or file renewal keeps or shortens the current deadline, Relay uses that cutoff without further early renewals. An earlier revocation or drain deadline still takes precedence. A renewal that extends the lease preserves the regular schedule.

The [pressure tests](tools/lab/tests/support/pressure.rs) cover a full output window, stalled input, excessive input, invalid cumulative receipts and drain cancellation. The real-time stall checks exercise both directions across multiple lease renewals.

A 64 KiB input limit includes queued and outstanding bytes. Adjacent data is compacted into runs of at most 32 KiB. Repeated resizes merge only when there is no intervening input. A separate 512-command limit bounds metadata even for alternating single-byte writes and resizes.

For a terminal IP on WSS port 443, a browser may send the configured literal IP in `Host` with or without `:443`. IPv6 addresses retain their brackets. The grant URL and endpoint allowlist still require an exact match. Control, standby and file listeners keep their own strict authority checks.

After 25 seconds in the ready state, Relay sends a WebSocket Ping. Only a Pong with the current random payload confirms both directions and schedules the next check 25 seconds later. One 30-second deadline covers sending and receiving the reply. On timeout Relay fails the connection, stops renewing and settles the task. Control frames do not count as terminal payload or acknowledge display output. Healthy terminals can stay idle.

V1 acknowledges output only. An empty browser send buffer cannot confirm an SSH write. When less than 32 KiB of input space remains, Relay can defer reading the next browser message for up to 50 ms. It resumes early when a maximum-size message fits, output credit runs out, or a stall deadline would fall inside the wait. Further traffic cannot restart this wait until at least 32 KiB is free. User close, resize and output receipts share this stream. SSH output, renewals, revocation and deadlines continue independently.

If an incoming message would exceed either input limit, Relay rejects the whole message and ends that session with `terminal.slow_consumer`. A stalled SSH write or resize, blocked output send, or missing output acknowledgment for 30 seconds uses the same fatal error. V1 cannot identify the direction from this code. Invalid acknowledgments still produce `protocol.invalid_state`.

A remote status, signal or EOF stops new client input and cancels the pending SSH write. Trailing output and a close must arrive within one five-second deadline. Later notifications do not extend it. A signal has no synthetic numeric exit code. Revocation and other authority deadlines still take precedence.

## Measuring terminal traffic

The loopback `/metrics` endpoint exports `dn7_payload_bytes_confirmed_total`, `dn7_payload_bytes_pending` and `dn7_payload_bytes_unknown` by direction. Upload counts terminal payload accepted by the SSH channel writer. Download counts output successfully written to the browser transport. Neither counter proves execution at the remote host or rendering at the client. Headers, resizes, heartbeats, acknowledgments and transport overhead are excluded.

The [ledger](src/usage.rs) reserves each operation against the current instance, allocation, period, task, direction and sequence. A cancelled operation that never started releases its credit. Started writes without evidence of completion remain uncertain. A later receipt can narrow that uncertainty once per confirmed byte, including after revocation. [Regression tests](tests/usage.rs) cover duplicate and conflicting notifications. The local counters span one boot, expose no account or device identifiers, and do not determine charges. Use online account metering below for durable Server evidence across roles.

## Timing a revocation

Each terminal or file role reports `dn7_revoke_stop_microseconds` on its private metrics endpoint. Cumulative `_bucket` counts include a 100,000 µs boundary, with `_count`, `_sum` and `_max` for the process lifetime. Time starts at receipt of the full control message before application decoding and ends when the matching owner blocks new business writes. The counters survive control reconnections. The labels contain only numeric bounds or `+Inf`. Read after settling for a stable snapshot.

Only owners with a matching authenticated lease record revocations. A second attachment still waiting for approval stops without contributing a second sample. They exclude network transit to Relay, meter stops, lease expiry and final settlement of writes already underway. Track client-visible closure separately. The [mixed-load lab](tools/lab/load/README.md) compares both intervals, cross-checks payload bytes and tracks open descriptors alongside process memory.

## Shared pacing

[The scheduler](src/usage/pacing/mod.rs) supports preallocated shares. Each share binds an account reference and a period to a rate, burst, priority, high-speed allowance and optional reduced rate. Uploads and downloads use one aggregate bucket. Every grant also consumes the node’s independent forwarding capacity. Rates use bits per second. Bursts use bytes and cannot exceed 250 ms at the authorized rate. The authority must partition the budgets before giving another instance or role a share.

Physical node rates and bursts reserve 70% for bulk work, 25% for interaction and 5% for the host. The host retains rounding remainders. A 200 Mbps node allocates 140, 50 and 10 Mbps. A 30 Mbps node allocates 21, 7.5 and 1.5 Mbps. Split gross shares across processes before provisioning. Never assign the entire node budget to multiple instances. The minimum node burst is four bytes. Depleted bulk rate credit queues eligible work.

Files and independently authorized private networks share the bulk class. The classifier does not enable network forwarding. In this local integration, terminal requests of at most 1 KiB may use the interactive pool, up to 64 KiB/s and a 16 KiB burst per allocation. Excess terminal traffic uses the bulk pool. These thresholds require host benchmarks. Both classes still share one account rate and remaining allowance.

Ultra has Priority (first), Pro has Priority (second) and Free has Standard (third). When all three lanes have eligible tasks, Relay rotates them at 4:2:1. It rotates accounts within each lane before selecting tasks. The two classes alternate when both have eligible work. Each has independent priority and account rotation. Each write respects the remaining credit, high-speed boundary and a 16 KiB quantum. For larger writes, a partial refill can be batched up to 4 KiB, bounded by the request, remaining credit, bucket size and a 10 ms coalescing window. Short terminal messages can use immediate credit. The queue holds no payload credit while waiting. Task cancellation removes queued demands. A hard stop prevents new writes. Issued node permits stay spent even after cancellation. Account usage counts only confirmed payload.

Run `cargo test --frozen --test pacing` for [joint bandwidth and cancellation tests](tests/pacing.rs). The 1 Mbps test rate and 4 KiB remaining allowance are synthetic inputs. These simulations do not measure ISP usage or enable paid service.

## Online account metering

A local terminal or file role can opt in to [Metering V1](https://github.com/Digital-Network-7/DN7-Core/tree/b490690921df0f281dbf497d047885e68602767a8d055fadb4de848289702057/contracts/metering/v1). Enroll the matching roles in Server, set `"online_metering": true` in each private `admission.json` and append `--metering-dir <separate-directory>` to its launch command. The configuration and flag must agree. Simulation and online authorization cannot coexist. Keep these local-only profiles off public networks.

The [dedicated directory](src/metering/policy.rs) contains exactly `metering.json`, `control-ca.der`, `control.der`, `instance.der` and `instance.key`. Use a private non-root directory and owner-only regular files. Pin the unique Server leaf, issue a separate client leaf with the sole common name `<instance UUID>.meter` and use a different key from every business credential. The matching operator configuration on Server approves accounts, individual rates and budget references. An isolated [example](tools/lab/metering_lab.py) provisions all three roles.

| Local setting | Meaning |
| --- | --- |
| `control` | Dedicated 127.0.0.1 address with a separate unprivileged port. |
| `relay_id`, `instance_id` | Exact enrolled business identities. |
| `node_bps`, `node_burst_bytes` | Positive integer bit rate and decimal byte string for the node bucket. |
| `forwarding_bytes`, `lifetime_ms` | Positive decimal string of logical permits for this boot and a positive integer lifetime. |

The role establishes an independent TLS 1.3 connection before serving business traffic. It requires a matching account grant after authorization and before connecting to SSH. A directory listing has no file payload allowance. Time is bounded by both clocks. Renewals cannot reset bandwidth or restore spent bytes. A stop fences the affected allocation. Losing the metering connection retires the role without fallback. Re-enroll with a fresh identity before restarting it.

The [controller](src/metering/driver.rs) submits cumulative per-task evidence at 15-second intervals and on completion. Replies must echo the committed data. An ambiguous final write stays reserved. Late proof may narrow the unknown portion before retirement. When all attached tasks finish, the role normally waits 500 ms for reuse and returns only a fully reconciled share. It observes a further 250 ms burst cooldown. A refused settlement fences that budget.

At expiry, including UTC month rollover, forwarding stops immediately. If the final report still has unresolved bytes, they stay frozen in their original period. The Relay tracks the rate reservation separately. It uses the monotonic time it received the original grant or a longer renewal plus the issued TTL, keeping the latest of those deadlines. This conservative bound includes reply transit time. The 250 ms cooldown runs from that bound, even if evidence arrives later. A shorter renewal cannot release an earlier reservation. A late renewal cannot restore forwarding.

New requests keep their original ten-second timeout while the controller finishes the old reports and waits out any remaining cooldown. Each needs a fresh Server authorization. [Rollover tests](src/metering/tests/rollover.rs) cover late replies, refused settlements and cancellation while waiting.

When the node's forwarding deadline is reached, business traffic stops immediately. As on ordinary shutdown, the same authenticated meter has up to ten seconds to finish reports and returns, including zero-byte tasks granted too late to start. Losing the connection or its credentials ends that window. The Server journal survives Relay loss. Recovery of unresolved holds requires separate reconciliation.

Each share tracks up to 256 tasks, including finished tasks with unresolved writes. At capacity Relay rejects new joins to that share before requesting another grant. Existing tasks, late receipts and other accounts continue normally. When retiring a share with unresolved writes, Relay seals the remaining tasks together. A correction that changes an acknowledged snapshot before sealing keeps the whole group open for updated reports.

Only logical application bytes enter personal usage. The provider's physical traffic, accounting latency and independent operator safety margin require separate inputs. The local forwarding counter does not estimate an ISP bill or authorize a production rollout.

## SFTP operations

The [file adapter](src/files/sftp.rs) takes one authenticated SFTP V3 subsystem, a transfer grant and a preconfigured starting directory. It checks path components, directory permissions and raw UTF-8 names. It refuses to follow links, truncate listings or replace existing files. The target must enforce root isolation under a dedicated restricted account and exclude untrusted concurrent writers. SFTP V3 path checks alone cannot provide these guarantees or a snapshot for downloads.

Listings allow 1,024 visible entries and one each of `.` and `..`. Up to 128 private upload names may be hidden. Only the exact `.dn7-upload-<transfer UUIDv4>-<random UUIDv4>` format gets extra scanning space. The scan stops at 1,154 raw entries. The combined raw names and the encoded response each have a 256 KiB limit. Exceeding a limit fails the entire listing.

Blocks are limited to 32 KiB and lower advertised server limits. Uploads use an exclusive staging file in the same directory, verified size, sync where supported and successful close. A failed or cancelled remote write, staging check or publication check prevents reuse of that upload. Cleanup still requires current authorization and a matching temporary file. After acknowledgment of commit intent, the OpenSSH hardlink extension creates the new name atomically. Missing support disables upload. A lost acknowledgment leaves the outcome uncertain without a retry or removal of the destination. [Regression tests](tests/sftp.rs) run the local OpenSSH `sftp-server` directly over private pipes, covering concurrent conflicts, lost acknowledgments, empty files and data spanning many blocks. These tests cover only the SFTP layer.

After the commit checkpoint, a definitive refusal during the parent or staging checks can still be reported as failed before requesting publication. Only the original authorized connection may recheck a refused lookup for cleanup. Require agreement between the exclusive handle and closed path on owner, group, mode, modification time and size, then verify the full path again. Changed or missing entries, incomplete ownership evidence and ambiguous replies never authorize that cleanup. SFTP V3 supplies no stable file ID, so the confined single-writer namespace remains required. See the [publication and receipt tests](src/files/authority/tests/publication.rs).

Server retires a completed upload before answering later renewals. When a renewal denial races the upload's final reply, Relay stops file work and checks only the outstanding success report. An exact receipt already available on the original connection can confirm success. A missing or mismatched receipt leaves the outcome unconfirmed. Revocation and expiry still stop the operation.

One test limits a disposable `sftp-server` child to 4 KiB per regular file using `RLIMIT_FSIZE`. It checks a refused write and a write crossing the limit. Neither operation may publish the temporary file or change a pre-existing destination. A staging file with an unexpected length must remain for reconciliation. This exercises remote write failure without filling the disk. It does not emulate a particular filesystem's allocation or delayed flush errors.

## Production binary

Build only the production package with `cargo build --frozen --release -p dn7-relay --bin dn7-relay`. All modes validate their configuration. Every mode except `--unpaired` also requires its own [TLS identity](src/tls.rs). Run the process tests as an unprivileged user.

The [executable](src/main.rs) installs a process-wide Rust panic hook before starting Tokio. It prints a fixed diagnostic and omits the panic message, location and backtrace even with `RUST_BACKTRACE=full`. It does not catch panics or change unwinding. Startup failures also return fixed messages. [Process tests](tests/production.rs) verify rejected arguments and configurations without echoing captured diagnostics. OS crash reports, core dumps and output from other programs require separate controls.

| Command | Behavior |
| --- | --- |
| `dn7-relay --check <dir>` | Load settings and identities, then exit without opening listeners. |
| `dn7-relay --unpaired <dir>` | Before provisioning, read only `node.json`. Serve only `/livez` (200) and `/readyz` (always 503) on the loopback admin address. |
| `dn7-relay --standby <dir>` | Serve HTTP probes on the configured loopback admin address. `/livez` returns 200, `/readyz` stays at 503 and `/metrics` exposes control connectivity and occupied slots. |
| `dn7-relay --local <dir>` | Accept pinned loopback sessions after a single-boot claim, private signer checks and a successful control connection. |
| `dn7-relay --local-files <dir>` | Serve HTTPS file requests on an independent, loopback-only instance and a separately authenticated Transfer V1 control stream. |
| `dn7-relay --local-routes <dir>` | Accept Agent standby connections on a dedicated loopback instance with its own mTLS policy. |
| `dn7-relay --local-networks <dir>` | Receive local network invalidations with an independent TLS identity. No traffic forwarding. |

For a new node, run `--unpaired` explicitly with a directory containing a complete [node.json](src/config.rs). The process reads no keys, opens no data listener and makes no control connection. It rejects additional options. To activate a provisioned role, restart with the corresponding command. No other mode falls back to `--unpaired`.

For `--check`, `--standby`, `--local` and `--local-files`, the directory must contain `node.json`, `terminal.der`, `terminal.key`, `instance.der`, `instance.key` and `control-ca.der`. Certificates use DER and private keys use PKCS#8 DER. Only `--local` admits interactive sessions. The file role requires its own directory, instance, certificate authorities and signer. For an isolated end-to-end run, see [the workspace test](tools/lab/README.md#real-server-and-openssh). Keep test tools and temporary credentials out of production deployments.

The local node also requires `instance.id`, `admission.json` and a dedicated `signer.sock` in a private directory owned by the unprivileged service user. The [provisioning example](tools/lab/integrated.py) creates separate directories for Server, Relay and browser. Each admitted target binds a device and version, identity reference, local port, login name, Ed25519 host fingerprint, user public key and budget reference. The SSH adapter contacts the signer only after authenticating the server. No fallback to the user's SSH agent is permitted. This is a single-machine integration mode. It requires trusted local provisioning and a fresh enrollment after a restart. Dynamic registration, user key delivery and public destinations remain separate work.

## Transfer role

The [file service](src/files/service.rs) checks the destination, origin, request path, method, bearer ticket and exact upload length. It uses a new HTTPS connection per request, rejects account cookies, ranges, compressed or chunked content and accepts only the configured origin. Directory names and file content never enter the request URL. The shared listener code reuses the `terminal` setting and certificate file names for the dedicated HTTPS endpoint.

A private `files.json` supplements `admission.json` with a one-to-one device mapping, identity version, approved absolute starting directory, directory reference, allowed operations and maximum content bytes. The [local provisioning example](tools/lab/file_lab.py) creates the paired Server and Relay files in one run. The [enrollment checks](https://github.com/Digital-Network-7/DN7-Core/blob/70b8294ea89e2c4a35fc8a59418c45137d1853a23de4388cb607bcbdf5c533e9/contracts/transfer/v1/README.md#static-file-enrollment) bind the approved endpoints, account budget, SSH settings, local root, public key and operations. Both roles must verify the same reference. A checksum detects accidental drift. Keep the provisioning process and files trusted. The terminal role refuses any directory containing file policy. The Relay reports the initial streaming state before SSH login. It checks the authenticated, matching acknowledgment of each progress update, including the full byte count before publishing. An expired lease, closed control generation, revocation or lost report acknowledgment fences further file traffic. A lost acknowledgment after commit intent can leave the outcome uncertain.

The file role exposes `dn7_file_slots_used` and the same directional payload counters on its own private metrics endpoint. Upload counts acknowledged SFTP writes. Download counts completed client transport writes. A conflict can prevent publication after content was transferred. Closing a PTY leaves an independently authorized transfer running. Use [the file test](tools/lab/README.md#file-workspace) to verify these behaviors. This local setup has independent per-process counters. Cross-role allocation and durable billing remain separate work.

## Agent standby

[Route V1](https://github.com/Digital-Network-7/DN7-Core/tree/da2a7755dfe41e9ff8b3ecaaab4f2d6018ce80e47526023ae3501bd47d46d83e/contracts/route/v1) proves reachability for one Server assignment. Agent asks Server first, then connects once to the assigned Relay. [Relay](src/routes/mod.rs) requires the approved client certificate, the exact peer, Relay and instance IDs, and successful redemption on the current Server control connection. It sends the challenge to Agent. Server must still confirm the proof on the original Agent connection. Only ping, pong and close frames may follow. This role has no terminal access, file service or proxy destination.

The [standby configuration](src/routes/policy.rs) lives in a dedicated private directory owned by the unprivileged service user. All files must be private regular files, one link each. Provision fresh material at each boot. A successful claim creates `instance.claimed`. Keep the previous directory for diagnosis and never reuse the claim.

- `routes.json` contains `relay_id`, `instance_id`, distinct `127.0.0.1` addresses with unprivileged ports for `control`, `standby` and `admin`, `max_standby` (1–128) and `peers` (1–256 entries). Each entry binds `peer_id` to a `certificate` file named `<peer_id>.der`.
- Control requires `control-ca.der`, the pinned Server leaf `control.der`, `instance.der` and `instance.key`. Standby requires its own `standby-ca.der`, `standby.der`, `standby.key` and the pinned peer leaves. Each role must use a distinct key. Client common names must match `<instance_id>.instance` or `<peer_id>.peer` as an additional provisioning check.
- The Relay renews from the original request time. The earliest of expiration, revocation, loss of control, missing pong, peer departure and drain ends the connection. A failed mandatory loss notification retires the control generation. No tickets or proofs carry over to another connection.

The private admin port exposes `/livez`, `/readyz` and `/metrics`. The `dn7_standby_slots_used` gauge includes handshakes. Server owns the confirmed route state. Run `cargo test --frozen -p dn7-relay --test routes` for [process-level mTLS checks](tests/routes.rs) and `cargo test --frozen -p dn7-relay --lib routes::` for [virtual-time regressions](src/routes/tests.rs).

## Private network notices

The optional local receiver initiates a TLS 1.3 connection to a pinned, loopback-only Server. Use `network.json` with `control` and a `carrier` object containing `relay_id`, `instance_id` and `region`. Provision `instance.der`, `instance.key`, `control-ca.der` and `control.der` in the same private directory. Use distinct keys and a client common name of `<instance_id>.network`. Mixed directories, extra files and foreign identities are rejected.

Each connection begins empty. Apply [Network V1](https://github.com/Digital-Network-7/DN7-Core/tree/2d01779f8bf4a9b5fdf5caefab937c5265062c0201f015a2fe2486b76b39d257/contracts/network/v1) revisions in order, acknowledge exact duplicates and disconnect on regression or conflict. The receiver retains at most 65,536 network revisions per connection including withdrawals. If full it closes the connection instead of discarding checks. This memory bound does not count devices. Reconnect requires replay and synchronization. The role has no membership keys, packet listener or forwarding grants. Use the [four-process exercise](https://github.com/Digital-Network-7/DN7-Agent/blob/main/tools/local/README.md#private-network-notices) for validation.

## Related projects

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Relay/issues)
