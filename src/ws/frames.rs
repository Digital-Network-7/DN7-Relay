//! Pass at most one frame per read. Only the length prefix and a rolling
//! message budget are needed here. Tungstenite owns masking, UTF-8 and assembly.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use dn7_protocol::v1::{MAX_BINARY_BYTES, MAX_JSON_BYTES};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf},
    time::{Duration, Sleep, sleep},
};
use tokio_tungstenite::tungstenite::protocol::frame::coding::{Control, Data, OpCode};

use dn7_protocol::handshake::MAX_UPGRADE_BYTES;
const MAX_FRAGMENTS: usize = 64;
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(5);

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub struct Guard<S> {
    inner: BufReader<S>,
    server: bool,
    terminal: bool,
    upgrade: Option<Upgrade>,
    frame: Frame,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncRead> Guard<S> {
    pub(super) fn new(io: S, server: bool, terminal: bool) -> Self {
        Self {
            inner: BufReader::with_capacity(MAX_UPGRADE_BYTES + 1, io),
            server,
            terminal,
            upgrade: Some(Upgrade::default()),
            frame: Frame::default(),
            deadline: None,
        }
    }
}

#[derive(Default)]
struct Upgrade {
    bytes: usize,
    tail: u32,
    first_line_done: bool,
}

impl Upgrade {
    // The client handshake API otherwise consumes a coalesced first frame
    // without giving our message budget a chance to see its header.
    fn scan(&mut self, input: &[u8]) -> io::Result<Option<usize>> {
        for (i, &b) in input.iter().enumerate() {
            self.bytes += 1;
            // http::Uri strips fragments. Check the original request line too.
            if self.bytes > MAX_UPGRADE_BYTES
                || (self.bytes == 1 && b == b'\r')
                || (!self.first_line_done && b == b'#')
                || (b == b'\n') != (self.tail as u8 == b'\r')
            {
                return Err(invalid());
            }
            self.first_line_done |= b == b'\n';
            self.tail = (self.tail << 8) | u32::from(b);
            if self.tail == u32::from_be_bytes(*b"\r\n\r\n") {
                return Ok(Some(i + 1));
            }
        }
        Ok(None)
    }
}

struct Budget {
    bytes_left: usize,
    fragments_left: usize,
}

#[derive(Default)]
struct Frame {
    prefix: [u8; 4],
    used: usize,
    remaining: usize, // mask and payload
    message: Option<Budget>,
}

impl Frame {
    fn scan(&mut self, input: &[u8], server: bool, terminal: bool) -> io::Result<usize> {
        if self.remaining == 0 {
            for (i, &b) in input.iter().enumerate() {
                self.prefix[self.used] = b;
                self.used += 1;
                if self.used < 2 {
                    continue;
                }
                let [first, second, high, low] = self.prefix;
                if second & 0x7f == 126 && self.used < 4 {
                    continue;
                }
                self.used = 0;
                let len = match second & 0x7f {
                    // A canonical 64-bit length always exceeds both caps.
                    127 => return Err(invalid()),
                    126 => {
                        let n = u16::from_be_bytes([high, low]);
                        if n < 126 {
                            return Err(invalid());
                        }
                        usize::from(n)
                    }
                    n => usize::from(n),
                };
                if first & 0x70 != 0 || (second & 0x80 != 0) != server {
                    return Err(invalid());
                }
                self.charge(first, len, terminal)?;
                self.remaining = len + if server { 4 } else { 0 };
                return Ok(i + 1 + self.take_body(input.len() - i - 1));
            }
            Ok(input.len())
        } else {
            Ok(self.take_body(input.len()))
        }
    }

    fn take_body(&mut self, available: usize) -> usize {
        let n = available.min(self.remaining);
        self.remaining -= n;
        n
    }

    fn charge(&mut self, first: u8, len: usize, terminal: bool) -> io::Result<()> {
        let fin = first & 0x80 != 0;
        let cap = match OpCode::from(first & 0x0f) {
            OpCode::Control(Control::Close | Control::Ping | Control::Pong)
                if fin && len <= 125 =>
            {
                return Ok(());
            }
            OpCode::Data(Data::Text) if self.message.is_none() => MAX_JSON_BYTES,
            OpCode::Data(Data::Binary) if terminal && self.message.is_none() => MAX_BINARY_BYTES,
            OpCode::Data(Data::Continue) if self.message.is_some() => 0,
            _ => return Err(invalid()),
        };
        let budget = self.message.get_or_insert(Budget {
            bytes_left: cap,
            fragments_left: MAX_FRAGMENTS,
        });
        budget.bytes_left = budget.bytes_left.checked_sub(len).ok_or_else(invalid)?;
        budget.fragments_left = budget.fragments_left.checked_sub(1).ok_or_else(invalid)?;
        if fin {
            self.message = None;
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Guard<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(timer) = &mut this.deadline
            && timer.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let available = ready!(Pin::new(&mut this.inner).poll_fill_buf(cx))?;
        if available.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let input = &available[..available.len().min(out.remaining())];
        let n = if let Some(upgrade) = &mut this.upgrade {
            if let Some(end) = upgrade.scan(input)? {
                if this.server && end != available.len() {
                    return Poll::Ready(Err(invalid())); // data before the 101 response
                }
                this.upgrade = None;
                end
            } else {
                input.len()
            }
        } else {
            let n = this.frame.scan(input, this.server, this.terminal)?;
            let f = &this.frame;
            if f.used == 0 && f.remaining == 0 && f.message.is_none() {
                this.deadline = None;
            } else {
                this.deadline
                    .get_or_insert_with(|| Box::pin(sleep(MESSAGE_TIMEOUT)));
            }
            n
        };
        out.put_slice(&input[..n]);
        Pin::new(&mut this.inner).consume(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Guard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.get_mut()).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
    }
}
