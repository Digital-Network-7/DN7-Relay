//! Apply the shared policy only to accept on an already bound socket.
use dn7_policy::accept::Backoff;
use std::io::{self, Write};
use tokio::time::{Instant, sleep_until};

#[derive(Default)]
pub(super) struct Accept {
    policy: Backoff,
    until: Option<Instant>,
}

impl Accept {
    // A sibling branch can finish while we are waiting. Keep the absolute
    // deadline on the listener until the sleep completes, across select turns.
    pub(super) async fn next<T, F: Future<Output = io::Result<T>>>(
        &mut self,
        mut accept: impl FnMut() -> F,
    ) -> io::Result<T> {
        loop {
            if let Some(until) = self.until {
                sleep_until(until).await;
                self.until = None;
            }
            match accept().await {
                Ok(connection) => {
                    if self.policy.accepted(Instant::now().into_std()) {
                        let _ = writeln!(io::stderr(), "dn7-relay: public listener recovered");
                    }
                    return Ok(connection);
                }
                Err(error) => {
                    let Some(retry) = self.policy.failure(&error, Instant::now().into_std()) else {
                        return Err(error);
                    };
                    self.until = Some(retry.until.into());
                    if retry.report {
                        let _ =
                            writeln!(io::stderr(), "dn7-relay: public listener retry scheduled");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::Drain;
    use std::{future::ready, time::Duration};

    #[tokio::test(start_paused = true)]
    async fn drain_preempts_a_retry_and_other_listeners_remain_independent() {
        let mut incoming = Accept::default();
        let drain = Drain::default();
        let now = Instant::now();
        tokio::select! {
            biased;
            result = incoming.next(|| ready(Err::<(), _>(io::ErrorKind::OutOfMemory.into()))) => {
                panic!("transient failure escaped: {result:?}");
            }
            _ = ready(()) => {}
        }
        let deadline = incoming.until.unwrap();
        assert!(deadline > now);
        let mut other = Accept::default();
        other.next(|| ready(Ok(()))).await.unwrap();
        drain.request(Duration::ZERO);
        tokio::select! {
            biased;
            _ = drain.started() => {}
            _ = incoming.next(|| ready(Ok(()))) => panic!("accepted during drain"),
        }
        assert_eq!(Instant::now(), now);
        assert_eq!(incoming.until, Some(deadline));
    }

    #[tokio::test(start_paused = true)]
    async fn persistent_resource_failure_exits_the_accept_loop() {
        let mut incoming = Accept::default();
        let start = Instant::now();
        let mut calls = 0;
        let error = incoming
            .next(|| {
                calls += 1;
                assert!(calls <= 41);
                ready(Err::<(), _>(io::ErrorKind::OutOfMemory.into()))
            })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert!((Duration::from_secs(30)..Duration::from_secs(31)).contains(&start.elapsed()));
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_accepts_back_off_and_preserve_hard_errors() {
        let mut incoming = Accept::default();
        let start = Instant::now();
        let mut attempts = [
            Err(io::ErrorKind::ConnectionReset.into()),
            Err(io::ErrorKind::Interrupted.into()),
            Ok(7),
            Err(io::Error::other("permanent failure")),
        ]
        .into_iter();
        assert_eq!(
            incoming
                .next(|| ready(attempts.next().unwrap()))
                .await
                .unwrap(),
            7
        );
        assert!(start.elapsed() >= Duration::from_millis(30));
        let recovered = Instant::now();
        let error = incoming
            .next(|| ready(attempts.next().unwrap()))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "permanent failure");
        assert_eq!(Instant::now(), recovered);
    }
}
