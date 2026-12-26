# DN7 Relay local lab

**English** · [简体中文](README.zh-CN.md) · [Build instructions](../../README.md#build-and-test)

This test package exercises the Core V1 authorization flow on `127.0.0.1`. The [target adapter](src/sim.rs) only counts operations. No SSH server or browser is required.

## Verify a real SSH terminal

Use an unprivileged local account with Python 3.9+, `ssh-keygen` and `sshd`. From the repository root, run the following after preparing Core and Cargo dependencies.

```sh
sh scripts/core.sh check
cargo build --frozen -p dn7-relay-lab --bins --target-dir target
python3 tools/lab/openssh.py --check
```

The [launcher](openssh.py) selects free loopback ports, generates temporary Ed25519 host and test keys, pins the host key and starts a separate OpenSSH process. It does not change the system SSH configuration. Only a fixed program can run in this PTY. Forwarding, user startup hooks and password authentication are disabled for the test daemon. The test checks `stty size` at 43 × 137 and 27 × 91, split UTF-8, ANSI, Ctrl+C and exit status 7. The [authentication tests](../../tests/ssh.rs) cover both login methods with an independent in-process SSH server.

For browser development, `python3 tools/lab/openssh.py --web` uses the default ports below, requires the exact Origin `https://localhost:5173` and prints a temporary directory path for the local development proxy. Keep the API token on that proxy. Trust test certificates only in a disposable browser session. Stop with Ctrl+C. The restricted program accepts `help`, `stty size`, `unicode`, `wait`, `output` and `exit`. Its test keys and services are removed at shutdown.

## Run once

After preparing Core and Cargo dependencies, run this block from the **repository root** with `curl` installed. The shell waits for readiness, runs the client, then stops both services and removes the private directory.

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

A successful client prints these two lines.

```text
session.ready 137x43 window=262144
session.closed revoked
```

`lab-init` creates a **new** directory with mode `0700` and files with mode `0600`. It issues 24-hour certificates from separate web and control roots, discards both CA private keys and writes a random API token. Each process takes the same directory as its only argument. Keep the directory private. Never print the token, session tickets or keys, or install the lab roots into your system trust store.

## What happens

| Process | Role and default endpoints |
| --- | --- |
| `lab-authority` | Serves the HTTPS API on 19443 and accepts mutually authenticated WSS control connections on 18443 at `/relay/v1/control`. |
| `lab-relay` | Connects to the authority, accepts WSS at `/ws/v1/terminal` on 17443 and serves HTTP probes on 19090. The terminal origin must match `https://127.0.0.1:19443`. |
| `lab-smoke` | Requests a ticket, attaches over WSS, checks the terminal dimensions and 262144-byte output window, revokes the session and verifies the close reason. |

The [client](src/bin/lab-smoke.rs) sends the [Core example request](https://github.com/Digital-Network-7/DN7-Core/blob/v0.1.0-rc.1/contracts/v1/fixtures/valid/request/create.json) to `POST /api/v1/sessions` and revokes access with `DELETE /api/v1/sessions/{id}`. The [test API](src/api.rs) requires bearer authentication. For a lost create response, `POST /api/v1/sessions/status` takes the original body and `Idempotency-Key`. To replace a pending ticket, send the same request to `POST /api/v1/sessions/replace` with the current `X-Ticket-Generation`.

If readiness fails, check that all four ports are free. The relay claims its boot identity once, even if it crashes. Rerun the whole block with fresh credentials. For automatic port selection use `cargo test --frozen -p dn7-relay-lab --test processes`.

## Real Server and OpenSSH

Use an unprivileged account on macOS or Linux with Python 3, OpenSSH server, ssh-agent, ssh-add and ssh-keygen. Follow the [Server build instructions](https://github.com/Digital-Network-7/DN7-Server#run) in a sibling checkout and prepare both Core locks. From the Relay repository run the following commands.

```sh
cargo build --workspace --bins --frozen
(cd ../DN7-Server && cargo build --frozen)
python3 -B tools/lab/integrated.py --check --server ../DN7-Server/target/debug/dn7-server
```

This check creates a fresh Server database and account, saves an identity and device through the API, restarts Server with a matching policy, starts a separate SSH signer and opens a restricted OpenSSH PTY through the actual Relay binary. It verifies dimensions, UTF-8, ANSI, Ctrl+C, exit status and logout. The temporary SSH key goes into the isolated signer and is removed from disk before the test. The launcher never modifies the system trust store, user SSH configuration or existing agent. The session response goes to the WSS client through a pipe. Only the Server and Relay exchange control messages.

Omit `--check` to start a browser workspace on `https://localhost:5173` with the WebApp proxy pointing at `127.0.0.1:18700`. Relay uses ports 17443, 18443 and 19090. The launcher prints `DN7_TEST_DIR` for the browser test harness. Read the temporary `account.json` and `terminal.der` only from that private directory. Keep passwords, certificates and tickets out of logs and source control. Stop with Ctrl+C. All credentials and the database are disposable. Start over after editing the authorized device or identity to restore admission.

## File workspace

Build DN7 Server with file enrollment checks, for example [the compatible revision used in CI](https://github.com/Digital-Network-7/DN7-Server/tree/c28f93b3ed4eafa009d49ff7afd836efd4c34ce719746cf247e05bc4f897e2fc). The test also changes root, permissions, size, user and budget, one at a time. Each must fail before the Relay claims its boot identity. The following command adds an independently authenticated role with an HTTPS data endpoint, an isolated SSH signer and a single approved local OpenSSH account. Run on a trusted machine under an unprivileged account with `sftp-server` installed.

```sh
python3 -B tools/lab/integrated.py --check --files --server ../DN7-Server/target/debug/dn7-server
```

The [file checks](file_lab.py) compare empty files, a 65,537-byte file and a file larger than 4 MiB. They also cover names in Chinese, literal percent escapes, concurrent creation of the same name, ticket replay, a wrong origin, symlinks, interrupted uploads, explicit cancellation and logout. One upload pauses while a PTY is created and closed. Traffic counters are verified separately for each role. Add `--long-run` to keep an upload alive for over a minute, verify renewals and reject a different unused ticket after expiration.

For manual testing, omit `--check`. The additional file ports are 17445, 18445 and 19091. The test directory includes `transfer.der`, `transfer-ca.der` and an additional `transfer_origin` in `account.json`. Trust the certificates only in a disposable browser profile. No service on a public address is involved.

The forced command accepts the fixed terminal test program and a restricted set of OpenSSH SFTP requests. The initial directory is private and temporary. The OpenSSH `-d` option sets the starting path and provides no filesystem sandbox. Keep the ephemeral credentials private. Deployments must enforce confinement at the target and prevent untrusted changes to the namespace.

An interrupted upload may leave a hidden staging entry named `.dn7-upload-<task UUID>-<nonce>`. The task prefix helps identify an orphan. A matching name alone never authorizes deletion. No reconnection or background cleanup occurs after revocation. Only this disposable fixture removes its private tree on shutdown.

## Reproduce pacing with a real PTY and files

```sh
python3 -B tools/lab/integrated.py --check --files --paced --server ../DN7-Server/target/debug/dn7-server
python3 -B tools/lab/integrated.py --check --files --limit-check --server ../DN7-Server/target/debug/dn7-server
python3 -B tools/lab/integrated.py --check --files --limit-check download --server ../DN7-Server/target/debug/dn7-server
```

`--limit-check` tests exhaustion before and during upload when no excess traffic is authorized. The download case checks an exact partial body, an empty file and a JSON 503 before any non-empty success headers. Both cases reconcile payload counters on Relay and confirmed bytes on Server. Only the original connection with active authority may remove its own staging file. Revocation, expiry or ambiguous checkpoints never trigger a cleanup reconnect.

[This fixture](pacing_lab.py) assigns two disjoint rate and burst shares from one synthetic 30 Mbps allowance. The terminal uses 1 Mbps and 4 high-speed bytes. Files use 29 Mbps and 4,096 high-speed bytes. The deliberately small reduced rates and bursts exercise splitting inside a single terminal command and a file block. The run checks both high-speed totals, node permits, actual successful writes in both directions and an elapsed time bound. Add `--long-run` to cross the initial lease. All rates, durations and allowances here are test inputs.

Each role receives an optional `budget_simulation` object inside its private `admission.json`. It carries a monotonic boot lifetime, period, node rate, byte burst, forwarding permits and one share for each approved budget reference. The role refuses duplicate or unbound shares, invalid rates, malformed objects and explicit nulls before claiming its identity. Without the field, the isolated workspace uses observation mode. Keep this local test setup separate from live authorization and provider billing.

## Two roles sharing one Server allowance

Build the [pinned Server](https://github.com/Digital-Network-7/DN7-Server/tree/c28f93b3ed4eafa009d49ff7afd836efd4c34ce719746cf247e05bc4f897e2fc) and use its local debug binary. Only the lab processes trust the temporary certificates. All automated checks select loopback ports dynamically.

```sh
cargo build --workspace --bins --frozen
server=../DN7-Server/target/debug/dn7-server
python3 -B tools/lab/integrated.py --check --files --metered --server "$server"
python3 -B tools/lab/integrated.py --check --files --metered --long-run --server "$server"
python3 -B tools/lab/integrated.py --check --files --metered --meter-loss --server "$server"
```

[The fixture](metering_lab.py) configures an account with a deliberately tiny 4,100 B monthly limit and a reduced rate. The terminal can reserve 4 B and the file role 4,096 B. Its two rate shares sum to 10 Mbps at high speed and 8 Mbps in the reduced mode. These values exercise edge conditions. They do not define a commercial offer.

The first run checks missing or altered authorization, directory listing without traffic, a paused upload with a concurrent PTY, subsequent downloads, concurrent creates, cancellation and exact agreement between both Relay processes and the account API. The long check also verifies intermediate account snapshots and crosses the initial lease. The last check kills only its own temporary Server child while the transfer is blocked, verifies that both enrolled roles exit, then opens the same temporary database in maintenance mode to verify the original hold survives. A partial upload cannot be published, billed on assumption or deleted after loss of authority.

To exercise WebApp, use `--files --metered` without `--check` in the existing private browser workflow. It additionally reserves loopback port 18447. Never run an automated test against an existing personal profile.

## Provider budget, drain and hard stop

```sh
python3 -B tools/lab/integrated.py --check --files --metered --node-budget --server "$server"
```

[The node exercise](node_budget_lab.py) provisions a temporary, separate operator and the [pinned Server policy](https://github.com/Digital-Network-7/DN7-Server/blob/c28f93b3ed4eafa009d49ff7afd836efd4c34ce719746cf247e05bc4f897e2fc/docs/node-budget.md). No provider account is contacted. One synthetic aggregate limit covers both roles. A new observation alone cannot unlock the node. A drain prevents new grants, invalidates unused tickets and lets an existing upload finish before the original deadline. Verify the lock at the deadline, then require new evidence, an explicit resume and a new grant to download.

During the second upload, stop at the hard limit while the request body is incomplete. The control revoke and meter stop race on separate connections. The test requires the matching HTTP status and error code for the first signal, a failed task, attributed cleanup, exact personal totals and no published file. Control remains available for management.

## Capacity and recovery

The [mixed-load driver](load/README.md) runs 1 to 32 fixed PTYs with simultaneous SFTP transfers on a private Server and two local Relay processes. See the [measured results and limitations](load/RESULTS.md) before choosing a test profile.

## Owner confirmation and withdrawal

Use the [review-enabled Server](https://github.com/Digital-Network-7/DN7-Server/blob/3b55d1f90dde8b152de7ce9f72a14bb639e17f2aaee6f65b863a606f87c8793e/docs/host-keys.md) and Node 24. The [review exercise](host_key_lab.py) compares the proposed fingerprint with the key generated in this isolated fixture. Both roles refuse new grants until the owner confirms. It also checks a stale version, a mismatched profile and a second confirmation after withdrawal.

```sh
npm ci --prefix tools/lab/load --ignore-scripts --no-audit --no-fund
python3 -B tools/lab/integrated.py --check --files --host-keys --server "$server"
python3 -B tools/lab/integrated.py --check --files --host-keys --metered --server "$server"
```

With a live PTY and a partially streamed upload, one withdrawal closes the terminal and prevents file publication. Only the identified staging file may remain. The test checks retirement of unused tickets, resource release and fresh access after a new confirmation. The metered run also checks exact bidirectional payload totals and release of all reservations.

For a browser test omit `--check`. The temporary browser fixture includes the expected fingerprint in its private account file, separately from the Server response. In a real deployment, obtain the fingerprint from a trusted source independent of the proposed value.
