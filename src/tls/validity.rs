//! Connection lifetimes never outlast the certificate period, even after
//! a wall clock adjustment. rustls still authenticates each handshake.
use crate::Result;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{Instant, sleep_until};
use x509_parser::prelude::X509Certificate;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Root,
    Client,
    Server,
}

#[derive(Clone, Copy)]
pub(crate) struct Window {
    start: SystemTime,
    end: SystemTime,
    deadline: Instant,
}

fn date(t: i64) -> Result<SystemTime> {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(t.max(0) as u64))
        .ok_or("invalid certificate dates".into())
}
impl Window {
    #[cfg(test)]
    pub(crate) fn for_duration(lifetime: Duration) -> Self {
        Self {
            start: UNIX_EPOCH,
            end: SystemTime::now() + lifetime,
            deadline: Instant::now() + lifetime,
        }
    }
    pub(crate) fn read(der: &[u8], role: Role) -> Result<(Self, Vec<u8>)> {
        let (rest, cert) = x509_parser::parse_x509_certificate(der)?;
        if !rest.is_empty() || !exact_role(&cert, role)? {
            return Err("unapproved TLS role".into());
        }
        let start = date(cert.validity().not_before.timestamp())?;
        let end = date(cert.validity().not_after.timestamp())?;
        let now = Instant::now();
        let remaining = end.duration_since(SystemTime::now())?;
        let deadline = now
            .checked_add(remaining)
            .ok_or("certificate lifetime overflow")?;
        let window = Self {
            start,
            end,
            deadline,
        };
        if !window.live() {
            return Err("inactive TLS identity".into());
        }
        Ok((window, cert.public_key().raw.to_vec()))
    }
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            start: self.start.max(other.start),
            end: self.end.min(other.end),
            deadline: self.deadline.min(other.deadline),
        }
    }
    fn within(self, now: Instant, wall: SystemTime) -> bool {
        now < self.deadline && wall >= self.start && wall < self.end
    }
    pub(crate) fn live(self) -> bool {
        self.within(Instant::now(), SystemTime::now())
    }
    pub(crate) async fn expired(self) {
        while self.live() {
            sleep_until(self.deadline.min(Instant::now() + Duration::from_secs(1))).await
        }
    }
}

fn exact_role(cert: &X509Certificate<'_>, role: Role) -> Result<bool> {
    if role == Role::Root {
        return Ok(cert.is_ca());
    }
    let Some(ext) = cert.extended_key_usage()? else {
        return Ok(false);
    };
    let usage = ext.value;
    Ok(!cert.is_ca()
        && !usage.any
        && !usage.code_signing
        && !usage.email_protection
        && !usage.time_stamping
        && !usage.ocsp_signing
        && usage.other.is_empty()
        && usage.server_auth == (role == Role::Server)
        && usage.client_auth == (role == Role::Client))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn the_earliest_constraint_wins_after_wall_clock_changes() {
        let now = Instant::now();
        let wall = SystemTime::now();
        let late = Window {
            start: wall - Duration::from_secs(1),
            end: wall + Duration::from_secs(100),
            deadline: now + Duration::from_secs(100),
        };
        let early = Window {
            start: wall - Duration::from_secs(2),
            end: wall + Duration::from_secs(8),
            deadline: now + Duration::from_secs(8),
        };
        let valid = late.intersect(early);
        assert!(valid.within(now, wall));
        assert!(!valid.within(now, early.end));
        assert!(!valid.within(now, early.start));
        assert!(!valid.within(early.deadline, wall));
        valid.expired().await;
        assert_eq!(Instant::now(), early.deadline);
    }
}
