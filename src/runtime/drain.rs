//! Monotonic admission fence shared by handshakes and session owners.
use std::time::Duration;
use tokio::{sync::watch, time::Instant};

/// Starts open. Once draining, no request can reopen or extend a deadline.
#[derive(Clone)]
pub struct Drain(watch::Sender<Option<Instant>>);
impl Default for Drain {
    fn default() -> Self {
        Self(watch::channel(None).0)
    }
}
impl Drain {
    pub const MAX_GRACE: Duration = Duration::from_secs(300);
    pub fn request(&self, grace: Duration) {
        let by = Instant::now() + grace.min(Self::MAX_GRACE);
        self.0.send_if_modified(|current| {
            if current.is_some_and(|old| old <= by) {
                return false;
            }
            *current = Some(by);
            true
        });
    }
    pub fn is_draining(&self) -> bool {
        self.0.borrow().is_some()
    }
    pub(crate) fn expired(&self) -> bool {
        self.0.borrow().is_some_and(|by| Instant::now() >= by)
    }
    pub(crate) async fn started(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(Option::is_some).await;
    }
    pub(crate) async fn deadline(&self) {
        let mut rx = self.0.subscribe();
        loop {
            let end = *rx.borrow_and_update();
            if let Some(end) = end {
                tokio::select! {
                    _ = tokio::time::sleep_until(end) => return,
                    _ = rx.changed() => {}
                }
            } else {
                let _ = rx.changed().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn grace_is_capped_and_only_shortens() {
        let drain = Drain::default();
        let start = Instant::now();
        drain.request(Duration::MAX);
        assert!(drain.is_draining());
        assert_eq!(*drain.0.borrow(), Some(start + Duration::from_secs(300)));
        let deadline = drain.deadline();
        tokio::pin!(deadline);
        tokio::select! {
            _=&mut deadline=>panic!("ended early"),
            _=tokio::time::sleep(Duration::from_secs(20))=>{}
        }
        drain.request(Duration::from_secs(2));
        drain.request(Duration::from_secs(200));
        deadline.await;
        assert!(drain.expired());
        assert_eq!(start.elapsed(), Duration::from_secs(22));
    }
}
