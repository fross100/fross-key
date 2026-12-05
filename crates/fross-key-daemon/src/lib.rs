//! FrossKey daemon library. The binary in `main.rs` is a thin wiring layer so
//! that integration tests can drive the HTTP surface directly.

pub mod audit;
pub mod config;
pub mod http;
pub mod ipc;
pub mod store;
