<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Relay</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

DN7 Relay handles the DN7 data plane. The local environment supports the Core V1 authorization lifecycle and an interactive SSH terminal with bounded input, output credit, window changes, cancellation and exit status.

The [lab](tools/lab/README.md) uses an isolated authority on HTTPS and a mutually authenticated WSS control channel. Run either the simulated target for deterministic faults or a real loopback OpenSSH PTY with a restricted test program. The [SSH adapter](src/ssh.rs) validates the host key before requesting an identity. Only the explicit test tools supply a target policy at this stage. Production admission remains disabled.

## Build and test

On macOS or Linux, install [rustup](https://rustup.rs/), a C toolchain and Git with SHA-256 repository support. [rust-toolchain.toml](rust-toolchain.toml) selects Rust 1.100.1. The minimum supported version is 1.96.0.

Run these commands from the repository root with network access on first setup.

```sh
sh scripts/core.sh prepare
cargo fetch --locked
```

[core.lock](core.lock) pins [DN7 Core v0.1.0-rc.1](https://github.com/Digital-Network-7/DN7-Core/tree/v0.1.0-rc.1) and protocol V1. `prepare` compares the commit behind the remote annotated tag with the full SHA-256 ID. It creates `.deps/DN7-Core` only if absent. Cargo uses a local path, so [Cargo.lock](Cargo.lock) alone cannot verify the Core revision.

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

A running relay with an explicit policy stops admission on SIGTERM or Ctrl+C. The private ready probe then returns 503, the drain metric becomes 1, and pending setups stop. Established sessions remain subject to revocations and their lease deadlines throughout the grace period, at most five minutes. A second signal ends the grace period. The final close and state report have at most five additional seconds. No terminal bytes can be forwarded during this cleanup.

The [pressure tests](tools/lab/tests/support/pressure.rs) cover a full output window, stalled input, excessive input, invalid cumulative receipts and drain cancellation.

## Production binary

Build only the production package with `cargo build --frozen --release -p dn7-relay --bin dn7-relay`. The binary has two modes. Both refuse startup if the [node settings](src/config.rs) or required [TLS material](src/tls.rs) are missing or invalid.

| Command | Behavior |
| --- | --- |
| `dn7-relay --check <dir>` | Load settings and identities, then exit without opening listeners. |
| `dn7-relay --standby <dir>` | Serve HTTP probes on the configured loopback admin address. `/livez` returns 200, `/readyz` stays at 503 and `/metrics` exposes control connectivity and occupied slots. |

The directory must contain `node.json`, `terminal.der`, `terminal.key`, `instance.der`, `instance.key` and `control-ca.der`. Certificates use DER and private keys use PKCS#8 DER. Neither mode accepts sessions. Keep the test programs and credentials out of production deployments.

## Related projects

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Relay/issues)
