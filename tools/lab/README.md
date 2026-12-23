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
