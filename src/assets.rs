//! Frontend assets, embedded at compile time so the deployed artifact is one file.
//! `web/dist/probe.js` is committed so `cargo build` works without Node.

pub const INDEX_HTML: &str = include_str!("../web/index.html");
pub const PROBE_JS: &str = include_str!("../web/dist/probe.js");
