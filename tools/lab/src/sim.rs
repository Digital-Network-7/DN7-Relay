//! A counter-only test adapter. No socket, filesystem or SSH access.
use dn7_protocol::{
    ErrorCode,
    types::TerminalSize,
    v1::control::{Accepted, HostKeyPolicy, Target as Endpoint},
};
use dn7_relay::session::{Connection, Input, Output, Pty, PtyReader, PtyWriter, Target};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Clone, Default)]
pub struct Simulated(pub Arc<Counts>);
#[derive(Default)]
pub struct Counts {
    pub connections: AtomicUsize,
    pub ptys: AtomicUsize,
    pub released: AtomicUsize,
}
pub struct SimConnection(Arc<Counts>);
impl Target for Simulated {
    type Connection = SimConnection;
    async fn connect(&self, grant: &Accepted) -> Result<SimConnection, ErrorCode> {
        let Endpoint::PublicSsh { host, port } = &grant.target;
        let HostKeyPolicy::Pinned {
            algorithm,
            fingerprint,
        } = &grant.host_key_policy
        else {
            return Err(ErrorCode::SshHostKeyUnknown);
        };
        if algorithm != "ssh-ed25519" || fingerprint != "SHA256:EXAMPLE_ONLY" {
            return Err(ErrorCode::SshHostKeyChanged);
        }
        if host != "host.example.invalid"
            || port.get() != 22
            || grant.budget_ref != "lab-budget"
            || grant.config_version.get() != 1
        {
            return Err(ErrorCode::AuthInvalidGrant);
        }
        self.0.connections.fetch_add(1, Ordering::Relaxed);
        Ok(SimConnection(self.0.clone()))
    }
}
impl Connection for SimConnection {
    type Reader = Self;
    type Writer = NoInput;
    async fn open_pty(self, _size: TerminalSize) -> Result<Pty<Self, NoInput>, ErrorCode> {
        self.0.ptys.fetch_add(1, Ordering::Relaxed);
        Ok(Pty {
            reader: self,
            writer: NoInput,
            early: Default::default(),
        })
    }
}

pub struct NoInput;
impl PtyReader for SimConnection {
    async fn read(&mut self) -> Result<Output, ErrorCode> {
        std::future::pending().await
    }
}
impl PtyWriter for NoInput {
    async fn write(&mut self, item: Input) -> Result<(), ErrorCode> {
        match item {
            Input::Data(_) => Err(ErrorCode::ProtocolInvalidState),
            Input::Resize(_) => Ok(()),
        }
    }
}
impl Drop for SimConnection {
    fn drop(&mut self) {
        self.0.released.fetch_add(1, Ordering::Relaxed);
    }
}
