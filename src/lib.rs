//! DN7 Relay runtime primitives.

pub mod config;
pub mod preflight;
pub mod tls;
pub mod ws;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
mod control;
pub mod runtime;
pub mod session;

pub mod ssh;

#[cfg(unix)]
pub mod managed;

pub mod files;
mod metering;
pub mod usage;

#[cfg(unix)]
pub mod networks;
#[cfg(unix)]
pub mod routes;
