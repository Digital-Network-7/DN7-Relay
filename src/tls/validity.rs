//! Connection lifetimes never outlast the certificate period, even after
//! a wall clock adjustment. rustls still authenticates each handshake.
use crate::Result;
pub(crate) use dn7_policy::identity::Role;
use dn7_policy::{
    identity,
    lifetime::{self, unix_seconds},
};
use std::time::{Duration, SystemTime};
use tokio::time::{Instant, sleep_until};

#[derive(Clone, Copy)]
pub(crate) struct Window(lifetime::Window);

fn date(t: i64) -> Result<SystemTime> {
    Ok(unix_seconds(t.max(0) as u64)?)
}
impl Window {
    #[cfg(test)]
    pub(crate) fn for_duration(lifetime: Duration) -> Self {
        let mono = Instant::now();
        let wall = SystemTime::now();
        Self(
            lifetime::Window::at(
                SystemTime::UNIX_EPOCH,
                wall + lifetime,
                mono.into_std(),
                wall,
            )
            .unwrap(),
        )
    }
    pub(crate) fn read(der: &[u8], role: Role) -> Result<(Self, Vec<u8>)> {
        let cert = identity::parse(der).ok_or("invalid TLS certificate")?;
        if !identity::has_role(&cert, role) {
            return Err("unapproved TLS role".into());
        }
        let start = date(cert.validity().not_before.timestamp())?;
        let end = date(cert.validity().not_after.timestamp())?;
        let window = Self(lifetime::Window::at(
            start,
            end,
            Instant::now().into_std(),
            SystemTime::now(),
        )?);
        if !window.live() {
            return Err("inactive TLS identity".into());
        }
        Ok((window, cert.public_key().raw.to_vec()))
    }
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self(self.0.intersect(other.0))
    }
    fn within(self, now: Instant, wall: SystemTime) -> bool {
        self.0.contains(now.into_std(), wall)
    }
    pub(crate) fn live(self) -> bool {
        self.within(Instant::now(), SystemTime::now())
    }
    pub(crate) async fn expired(self) {
        let deadline = Instant::from_std(self.0.deadline());
        while self.live() {
            sleep_until(deadline.min(Instant::now() + Duration::from_secs(1))).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn the_earliest_constraint_wins_after_wall_clock_changes() {
        let now = Instant::now();
        let wall = SystemTime::now();
        let window = |before, after| {
            Window(
                lifetime::Window::at(
                    wall - Duration::from_secs(before),
                    wall + Duration::from_secs(after),
                    now.into_std(),
                    wall,
                )
                .unwrap(),
            )
        };
        let late = window(1, 100);
        let early = window(2, 8);
        let deadline = now + Duration::from_secs(8);
        let valid = late.intersect(early);
        assert!(valid.within(now, wall));
        assert!(!valid.within(now, early.0.end()));
        assert!(!valid.within(now, early.0.start()));
        assert!(!valid.within(deadline, wall));
        valid.expired().await;
        assert_eq!(Instant::now(), deadline);
    }
}
