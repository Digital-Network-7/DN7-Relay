//! Pin the host before requesting the single login method authorized for a grant.
//! No implicit ssh-agent, known_hosts, environment or user configuration.
use crate::session::{Connection, Input, Output, Pty, PtyReader, PtyWriter, Target};
use bytes::BytesMut;
use dn7_protocol::{
    ErrorCode::{
        self, AuthInvalidGrant, RelayUnavailable, SshAuthenticationFailed, SshHostKeyChanged,
        SshHostKeyUnknown,
    },
    types::TerminalSize,
    v1::{
        OUTPUT_WINDOW_BYTES,
        control::{Accepted, HostKeyPolicy},
    },
};
use russh::{
    ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client,
    keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use std::{
    net::{Shutdown, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, ErrorCode>;

/// A deployment must implement both gates. The resolver verifies the entire
/// target snapshot and returns a single approved IP+port. The identity gate
/// re-checks the authorization, configuration version and scope after KEX.
pub trait Policy: Clone + Send + Sync + 'static {
    fn destination(&self, grant: &Accepted) -> impl Future<Output = Result<SocketAddr>> + Send;
    fn identity(&self, grant: &Accepted) -> impl Future<Output = Result<Login>> + Send;
    fn observe(&self, grant: &Accepted, key: &ObservedKey) -> impl Future<Output = ()> + Send;
}

pub struct Login {
    pub username: String,
    pub method: Method,
}

pub enum Method {
    Key(Arc<PrivateKey>),
    Password(Zeroizing<String>),
    /// An explicit, already authorized signer stream. No environment lookup.
    #[cfg(unix)]
    Signer {
        key: Arc<russh::keys::PublicKey>,
        stream: tokio::net::UnixStream,
    },
}

/// Only public host identity metadata can leave the handshake.
#[derive(Clone, PartialEq, Eq)]
pub struct ObservedKey {
    pub algorithm: String,
    pub fingerprint: String,
}

#[derive(Clone)]
pub struct Ssh<P>(pub P);

/// Closing the owner also closes the TCP stream retained by the SSH task,
/// including while authentication or a channel write is pending.
struct Lifetime(std::net::TcpStream);
impl Drop for Lifetime {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

struct Verifier {
    expected: Option<ObservedKey>,
    observed: Arc<OnceLock<ObservedKey>>,
}

impl client::Handler for Verifier {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // A pin for a raw host key never approves a host certificate.
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let observed = ObservedKey {
            algorithm: key.algorithm().to_string(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        };
        let ok = self.expected.as_ref() == Some(&observed);
        Ok(self.observed.set(observed).is_ok() && ok)
    }
}

pub struct Authenticated {
    handle: client::Handle<Verifier>,
    _lifetime: Lifetime,
}

impl<P: Policy> Target for Ssh<P> {
    type Connection = Authenticated;
    async fn connect(&self, grant: &Accepted) -> Result<Authenticated> {
        let dest = self.0.destination(grant).await?;
        let expected = match &grant.host_key_policy {
            HostKeyPolicy::Unknown {} => None,
            HostKeyPolicy::Pinned {
                algorithm,
                fingerprint,
            } => Some(ObservedKey {
                algorithm: algorithm.clone(),
                fingerprint: fingerprint.clone(),
            }),
        };
        authenticate(dest, expected, self.0.identity(grant), |key| async move {
            self.0.observe(grant, &key).await
        })
        .await
    }
}

/// The identity future is never polled until the remote host has met its pin.
pub(crate) async fn authenticate<F: Future<Output = ()> + Send>(
    dest: SocketAddr,
    expected: Option<ObservedKey>,
    identity: impl Future<Output = Result<Login>> + Send,
    observe: impl FnOnce(ObservedKey) -> F + Send,
) -> Result<Authenticated> {
    if dest.port() == 0 || dest.ip().is_unspecified() || dest.ip().is_multicast() {
        return Err(AuthInvalidGrant);
    }
    let unknown = expected.is_none();
    let observed = Arc::new(OnceLock::new());
    let verifier = Verifier {
        expected,
        observed: observed.clone(),
    };
    let mut config = client::Config::default();
    config.window_size = 64 * 1024;
    config.maximum_packet_size = 32 * 1024;
    config.channel_buffer_size = 16;
    config.max_channels = 1;
    config.keepalive_interval = Some(Duration::from_secs(15));
    config.keepalive_max = 3;
    config.nodelay = true;
    tokio::task::yield_now().await;
    let tcp = TcpStream::connect(dest)
        .await
        .map_err(|_| RelayUnavailable)?;
    tcp.set_nodelay(true).map_err(|_| RelayUnavailable)?;
    let raw = tcp.into_std().map_err(|_| RelayUnavailable)?;
    let guard = Lifetime(raw.try_clone().map_err(|_| RelayUnavailable)?);
    let tcp = TcpStream::from_std(raw).map_err(|_| RelayUnavailable)?;
    let mut handle = match client::connect_stream(Arc::new(config), tcp, verifier).await {
        Ok(handle) => handle,
        Err(russh::Error::UnknownKey) => {
            if let Some(key) = observed.get() {
                observe(key.clone()).await;
            }
            return Err(if unknown {
                SshHostKeyUnknown
            } else {
                SshHostKeyChanged
            });
        }
        Err(_) => return Err(RelayUnavailable),
    };
    if unknown || observed.get().is_none() {
        return Err(SshHostKeyUnknown);
    }
    // Yield to the owner so a queued revoke, timeout or client close can
    // preempt each authorization-sensitive step.
    tokio::task::yield_now().await;
    let Login { username, method } = identity.await?;
    if username.is_empty() || username.len() > 256 || username.chars().any(char::is_control) {
        return Err(AuthInvalidGrant);
    }
    tokio::task::yield_now().await;
    let auth = match method {
        Method::Key(key) => {
            handle
                .authenticate_publickey(username, PrivateKeyWithHashAlg::new(key, None))
                .await
        }
        #[cfg(unix)]
        Method::Signer { key, stream } => {
            let mut signer = russh::keys::agent::client::AgentClient::connect(stream);
            handle
                .authenticate_publickey_with(username, (*key).clone(), None, &mut signer)
                .await
                .map_err(|_| russh::Error::SendError)
        }
        Method::Password(password) => {
            handle
                .authenticate_password(username, password.as_str())
                .await
        }
    }
    .map_err(|_| SshAuthenticationFailed)?;
    if !auth.success() {
        return Err(SshAuthenticationFailed);
    }
    Ok(Authenticated {
        handle,
        _lifetime: guard,
    })
}
impl Authenticated {
    /// Keep this connection alive in the task owner. Dropping it must interrupt
    /// pending SFTP operations even if a background packet reader holds the channel.
    pub(crate) async fn sftp(
        &self,
    ) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static + use<>>
    {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|_| RelayUnavailable)?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|_| RelayUnavailable)?;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => return Ok(channel.into_stream()),
                Some(ChannelMsg::WindowAdjusted { .. }) => continue,
                _ => return Err(RelayUnavailable),
            }
        }
    }
}

pub struct Reader {
    _session: Authenticated,
    channel: ChannelReadHalf,
    stream: RemoteStream,
}
pub struct Writer(ChannelWriteHalf<client::Msg>);

async fn confirmation(
    channel: &mut russh::Channel<client::Msg>,
    early: &mut BytesMut,
) -> Result<()> {
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Success => return Ok(()),
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                if data.len() > OUTPUT_WINDOW_BYTES as usize - early.len() {
                    return Err(ErrorCode::TerminalSlowConsumer);
                }
                early.extend_from_slice(&data);
            }
            ChannelMsg::WindowAdjusted { .. } | ChannelMsg::XonXoff { .. } => continue,
            _ => return Err(RelayUnavailable),
        }
    }
    Err(RelayUnavailable)
}

impl Connection for Authenticated {
    type Reader = Reader;
    type Writer = Writer;
    async fn open_pty(self, size: TerminalSize) -> Result<Pty<Reader, Writer>> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|_| RelayUnavailable)?;
        let mut early = BytesMut::new();
        channel
            .request_pty(
                true,
                "xterm-256color",
                size.cols().into(),
                size.rows().into(),
                0,
                0,
                &[],
            )
            .await
            .map_err(|_| RelayUnavailable)?;
        confirmation(&mut channel, &mut early).await?;
        channel
            .request_shell(true)
            .await
            .map_err(|_| RelayUnavailable)?;
        confirmation(&mut channel, &mut early).await?;
        let (reader, writer) = channel.split();
        Ok(Pty {
            reader: Reader {
                _session: self,
                channel: reader,
                stream: RemoteStream::default(),
            },
            writer: Writer(writer),
            early: early.freeze(),
        })
    }
}

// SSH orders the data stream but permits a process result before EOF and
// trailing output. Freeze input on the first notice. The session owner runs
// the deadline even if a full output window prevents further channel reads.
enum Termination {
    Status(u32),
    Signal,
}
#[derive(Default)]
struct RemoteStream {
    result: Option<Termination>,
    eof: bool,
}
impl RemoteStream {
    fn exit(&self) -> Output {
        Output::Exit(match self.result {
            Some(Termination::Status(code)) => Some(code),
            _ => None,
        })
    }
    fn receive(&mut self, next: Option<ChannelMsg>) -> Result<Option<Output>> {
        match next {
            Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. })
                if !self.eof =>
            {
                Ok((!data.is_empty()).then_some(Output::Data(data)))
            }
            Some(ChannelMsg::ExitStatus { exit_status }) if self.result.is_none() => {
                self.result = Some(Termination::Status(exit_status));
                Ok(Some(Output::Finishing))
            }
            Some(ChannelMsg::ExitSignal { .. }) if self.result.is_none() => {
                self.result = Some(Termination::Signal);
                Ok(Some(Output::Finishing))
            }
            Some(ChannelMsg::Eof) if !self.eof => {
                self.eof = true;
                Ok(Some(Output::Finishing))
            }
            Some(ChannelMsg::Close) => Ok(Some(self.exit())),
            None if self.eof && self.result.is_some() => Ok(Some(self.exit())),
            Some(ChannelMsg::WindowAdjusted { .. } | ChannelMsg::XonXoff { .. }) => Ok(None),
            _ => Err(RelayUnavailable),
        }
    }
}

impl PtyReader for Reader {
    async fn read(&mut self) -> Result<Output> {
        loop {
            if let Some(output) = self.stream.receive(self.channel.wait().await)? {
                return Ok(output);
            }
        }
    }
}
impl PtyWriter for Writer {
    async fn write(&mut self, item: Input) -> Result<()> {
        match item {
            Input::Data(bytes) => self.0.data_bytes(bytes).await,
            Input::Resize(size) => {
                self.0
                    .window_change(size.cols().into(), size.rows().into(), 0, 0)
                    .await
            }
        }
        .map_err(|_| RelayUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_result_freezes_input_but_preserves_trailing_output() {
        let mut stream = RemoteStream::default();
        let notice = ChannelMsg::ExitStatus { exit_status: 7 };
        assert!(matches!(
            stream.receive(Some(notice)),
            Ok(Some(Output::Finishing))
        ));
        let bytes = ChannelMsg::Data {
            data: vec![5, 6].into(),
        };
        assert!(
            matches!(stream.receive(Some(bytes)),Ok(Some(Output::Data(bytes))) if bytes.as_ref()==[5,6])
        );
        assert!(matches!(
            stream.receive(Some(ChannelMsg::Close)),
            Ok(Some(Output::Exit(Some(7))))
        ));
    }
    #[test]
    fn signals_finish_without_fabricating_an_exit_code() {
        let mut stream = RemoteStream::default();
        let signal = ChannelMsg::ExitSignal {
            signal_name: russh::Sig::TERM,
            core_dumped: false,
            error_message: String::new(),
            lang_tag: String::new(),
        };
        assert!(matches!(
            stream.receive(Some(signal)),
            Ok(Some(Output::Finishing))
        ));
        assert!(matches!(
            stream.receive(Some(ChannelMsg::Eof)),
            Ok(Some(Output::Finishing))
        ));
        assert!(matches!(stream.receive(None), Ok(Some(Output::Exit(None)))));
    }
    #[test]
    fn conflicting_status_or_data_after_eof_is_rejected() {
        let mut stream = RemoteStream::default();
        assert!(stream.receive(None).is_err());
        stream.receive(Some(ChannelMsg::Eof)).unwrap();
        assert!(
            stream
                .receive(Some(ChannelMsg::Data {
                    data: vec![1].into()
                }))
                .is_err()
        );
        stream
            .receive(Some(ChannelMsg::ExitStatus { exit_status: 3 }))
            .unwrap();
        assert!(
            stream
                .receive(Some(ChannelMsg::ExitStatus { exit_status: 0 }))
                .is_err()
        );
        assert!(matches!(
            stream.receive(Some(ChannelMsg::Close)),
            Ok(Some(Output::Exit(Some(3))))
        ));
    }
}
