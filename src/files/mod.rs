//! Separately authorized, bounded file operations.
#[cfg(unix)]
mod authority;
#[cfg(unix)]
mod http;
#[cfg(unix)]
mod service;
pub mod sftp;
#[cfg(unix)]
pub use service::{run, run_authorized};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Invalid,
    Denied,
    RenewalDenied,
    Failed,
    AtCapacity,
    Unavailable,
}
type Outcome<T> = std::result::Result<T, Fault>;
impl From<sftp::FileError> for Fault {
    fn from(e: sftp::FileError) -> Self {
        if e == sftp::FileError::Denied {
            Self::Denied
        } else {
            Self::Failed
        }
    }
}
impl From<crate::usage::Error> for Fault {
    fn from(_: crate::usage::Error) -> Self {
        Self::Unavailable
    }
}
