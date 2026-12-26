//! One observer per negotiated terminal or file control generation.
//! Keep the stop wait registered while unrelated RPCs are being written.

use crate::{runtime::Drain, usage::LocalBooks};
use dn7_protocol::admission::v1::{REFRESH, State};
use tokio::time::sleep;

pub(crate) struct Source {
    pub(crate) drain: Drain,
    pub(crate) books: Option<LocalBooks>,
}

impl Source {
    pub(super) fn current(&self) -> State {
        if self.drain.is_draining() || self.books.as_ref().is_some_and(|b| !b.admits()) {
            State::Stopped
        } else {
            State::Ready
        }
    }

    pub(super) fn active(&self, state: State) -> Option<&Self> {
        (state == State::Ready).then_some(self)
    }
}

/// The caller pins this future across writes. No timer, subscription or
/// additional text is needed after a stop or on a legacy connection.
pub(super) async fn next(source: Option<&Source>) -> State {
    let Some(source) = source else {
        return std::future::pending().await;
    };
    tokio::select! {
        biased;
        _ = source.drain.started() => State::Stopped,
        _ = async {
            if let Some(books) = &source.books {
                books.admission_closed().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => State::Stopped,
        _ = sleep(REFRESH) => source.current(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        control::{Link, Revocations, Terminal, drive_observed},
        usage::{
            Direction,
            pacing::{Node, Rate, Share, Traffic},
        },
        ws,
    };
    use dn7_protocol::admission::v1::{HEADER, VERSION};
    use futures_util::{FutureExt, StreamExt};
    use std::time::Duration;
    use tokio::{
        io::duplex,
        sync::watch,
        time::{Instant, advance, timeout},
    };
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::{
            Message,
            handshake::server::{Request, Response},
        },
    };
    use uuid::Uuid;

    #[tokio::test(start_paused = true)]
    async fn first_status_precedes_ping_and_reconnect_rechecks_drain() {
        let source = Source {
            drain: Drain::default(),
            books: None,
        };
        for first in [State::Ready, State::Stopped] {
            let (a, b) = duplex(4096);
            #[allow(clippy::result_large_err)]
            let confirm = |r: &Request, mut resp: Response| {
                assert!(r.headers().get_all(HEADER).iter().eq([VERSION]));
                resp.headers_mut()
                    .insert(HEADER, http::HeaderValue::from_static(VERSION));
                Ok(resp)
            };
            let (local, peer) = tokio::join!(
                ws::control(
                    a,
                    "wss://authority.example/relay/v1/control",
                    ws::CONTROL_PATH
                ),
                accept_hdr_async(b, confirm),
            );
            let (local, enabled) = local.unwrap();
            assert!(enabled);
            let mut peer = peer.unwrap();
            let (links, mut receiver) = watch::channel(None::<Link<Terminal>>);
            let drive = drive_observed(local, &links, Revocations::default(), Some(&source));
            let observe = async {
                receiver.changed().await.unwrap();
                assert_eq!(
                    peer.next().await.unwrap().unwrap(),
                    Message::text(first.wire())
                );
                assert!(peer.next().await.unwrap().unwrap().is_ping());
                if first == State::Ready {
                    advance(REFRESH).await;
                    assert_eq!(
                        peer.next().await.unwrap().unwrap(),
                        Message::text(State::Ready.wire())
                    );
                    source.drain.request(Duration::from_secs(60));
                    let status = timeout(Duration::from_millis(1), peer.next())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    assert_eq!(status, Message::text(State::Stopped.wire()));
                }
                advance(REFRESH).await;
                if first == State::Ready {
                    assert!(peer.next().await.unwrap().unwrap().is_ping());
                }
                assert!(peer.next().now_or_never().is_none());
            };
            tokio::select! {
                result = drive => panic!("unexpected exit: {result:?}"),
                _ = observe => {}
            }
        }
    }

    fn limited() -> LocalBooks {
        let rate = Rate::quarter_second(1_000_000).unwrap();
        let node = Node {
            rate,
            forwarding_bytes: 1,
            expires: Instant::now() + Duration::from_secs(60),
        };
        let share = Share {
            rate,
            allocation: Uuid::new_v4(),
            period: 1,
            priority: 1,
            high_bytes: 2,
            overage: None,
        };
        LocalBooks::provisioned(Uuid::new_v4(), node, [("owner".into(), share)]).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn final_permit_wakes_all_observers_without_invalidating_the_write() {
        let books = limited();
        let source = Source {
            drain: Drain::default(),
            books: Some(books.clone()),
        };
        let mut a = std::pin::pin!(next(Some(&source)));
        let mut b = std::pin::pin!(next(Some(&source)));
        let writer = books.begin("owner", Uuid::new_v4()).unwrap();
        assert!(a.as_mut().now_or_never().is_none());
        assert!(b.as_mut().now_or_never().is_none());
        let mut permit = writer
            .schedule(Direction::Download, Traffic::File, 1)
            .await
            .unwrap();
        assert_eq!(a.now_or_never(), Some(State::Stopped));
        assert_eq!(b.now_or_never(), Some(State::Stopped));
        assert_eq!(source.current(), State::Stopped);
        assert_eq!(next(Some(&source)).now_or_never(), Some(State::Stopped));
        assert!(books.begin("owner", Uuid::new_v4()).is_err());
        assert_eq!(books.remaining().unwrap(), Some(0));
        permit.start().unwrap();
        permit.confirm_all().unwrap();
        assert!(books.permits_active());
        assert!(next(source.active(State::Stopped)).now_or_never().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn local_book_drain_and_expiry_wake_without_a_process_signal() {
        for early in [true, false] {
            let books = limited();
            let source = Source {
                drain: Drain::default(),
                books: Some(books.clone()),
            };
            let mut closed = std::pin::pin!(books.admission_closed());
            assert!(closed.as_mut().now_or_never().is_none());
            if early {
                books
                    .drain_at(Instant::now() + Duration::from_secs(10))
                    .unwrap();
            } else {
                advance(Duration::from_secs(60)).await;
            }
            assert!(closed.now_or_never().is_some());
            assert_eq!(source.current(), State::Stopped);
            assert_eq!(books.permits_active(), early);
            assert!(!source.drain.is_draining());
        }
    }
}
