//! Cross-Layer Contradiction Probe.
//!
//! Pure logic (`parse`, `ua`, `engine`, `types`) is exposed as a library so that
//! integration tests can exercise it. All I/O lives in `sniffer`, `db`, `routes`.

pub mod assets;
pub mod config;
pub mod db;
pub mod engine;
pub mod parse;
pub mod routes;
pub mod sniffer;
pub mod store;
pub mod types;
pub mod ua;
