# Bug log

Format: **symptom → root cause → fix → how it was detected.** Only real issues hit while building.

---

### 1. Build impossible: the crate had no binary and no embedded assets
- **Symptom:** the first session stopped before `src/main.rs`, `web/index.html` and `web/dist/probe.js` existed. `src/assets.rs` `include_str!`s both web files, so even `cargo test` couldn't compile the library, and there was no `probe` binary at all.
- **Root cause:** the build was interrupted mid-milestone. The library was finished (parser, engine, store, sniffer, routes), but the wiring and frontend weren't.
- **Fix:** temporary empty stubs for the two web files, to confirm the existing 31 tests passed in isolation. Then wrote `main.rs` and the real frontend, and committed `web/dist/probe.js` so `cargo build` never needs Node.
- **Detected by:** comparing the repo against §3 of the guide before writing any code. `include_str!` paths are checked at compile time, so this would have been a hard error.

### 2. One `axum_server::Handle` shared by two listeners
- **Symptom (latent):** the first draft of `serve_tls` passed clones of a single `Handle<SocketAddr>` to both the HTTPS server and the :80 redirect server. It compiled fine.
- **Root cause:** an `axum_server::Handle` tracks *one* server's listening address and connection count. Sharing it makes `listening()` race between the two binds, and graceful shutdown waits on a mixed connection count.
- **Fix:** one handle per listener. A single spawned task waits for SIGTERM/Ctrl-C and calls `graceful_shutdown(Some(10s))` on both.
- **Detected by:** reading `axum-server-0.8.0/src/handle.rs` (the `HandleInner` holds a single `addr: Mutex<Option<A>>`) while checking the API against the source, not guessing signatures (§4).

### 3. `cargo clippy -D warnings` failed on code from the first session
- **Symptom:** clippy errors `manual_is_multiple_of` (`parse.rs`, hex decoder `len % 2 != 0`) and `unnecessary_cast` (`sniffer.rs`, `libc::PACKET_OUTGOING as u8`).
- **Root cause:** the toolchain is newer (Rust 1.100). Its clippy has `manual_is_multiple_of`. And in the current `libc` crate, `PACKET_OUTGOING` is already a `u8`, so the defensive cast became a lint error.
- **Fix:** `!clean.len().is_multiple_of(2)`, and compare `sll_pkttype` directly with `libc::PACKET_OUTGOING`.
- **Detected by:** the end-of-milestone `cargo clippy --all-targets -- -D warnings` gate (§14).

### 4. Can't run the sniffer end to end without root in the dev sandbox
- **Symptom:** `unshare -rn` (a rootless user + net namespace, which would give CAP_NET_RAW on a private `lo`) failed with `write failed /proc/self/uid_map: Operation not permitted`.
- **Root cause:** the host has `kernel.apparmor_restrict_unprivileged_userns = 1` (Ubuntu default since 23.10), so unprivileged user namespaces can't map UIDs.
- **Fix:** none possible without root. The live run needs `sudo setcap … target/debug/probe` (i.e. `make dev`). The HTTP paths are covered in-process instead (`tests/engine_cases.rs::routes`, with a fake `ConnectInfo`), and the EPERM path was checked by hand: without the capability the binary exits 1 with the §5.1 message.
- **Detected by:** trying to automate matrix rows 2–4.
- **Resolved:** the human ran `setcap` on the dev binary, and the full live loopback run then passed. Each SYN was logged exactly once, which confirms the `PACKET_OUTGOING` filter drops loopback's duplicate outgoing copy.
