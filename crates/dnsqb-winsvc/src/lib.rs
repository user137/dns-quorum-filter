#![deny(unsafe_code)]
#![warn(clippy::pedantic)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! The Windows service (SCM) side of the `dnsqb-service` server edition
//! (T-305 batch 7b): the dispatcher, the control handler and the status
//! reports, behind one safe [`run`]. Empty off Windows.
//!
//! `windows_service::define_windows_service!` expands an `unsafe` block into
//! the crate that invokes it; this crate exists so that block is not in
//! `dnsqb-service`, which forbids `unsafe` code.

#[cfg(windows)]
mod service;

#[cfg(windows)]
pub use service::{run, Error, Status};
