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

### 5. BlackBerry (and any unrecognised UA) was silently judged as the real OS → false PASS
- **Symptom:** in Brave on a Linux laptop, a UA switcher set to BlackBerry 9900, PlayBook or BB10 came back **PASS** on every check, with `os_ttl` showing "Linux (from navigator.platform)". The same switcher set to Android also passed.
- **Root cause:** `claimed_os` checks UA-CH, then the UA string, then `navigator.platform`. BlackBerry UAs matched nothing, so it fell through to `navigator.platform`, which a UA switcher never changes. It still said `Linux x86_64`, so the probe compared the *real* OS with the *real* SYN and found them consistent. The spoofed claim was never evaluated. For Android, the GPU checks would normally catch it (Mesa on a "phone"), but Brave reports the WebGL renderer as just `"Brave"`, so they had nothing to work with.
- **Fix:** v0.3. Added `ClaimedOs::BlackBerry`, so the UA claim is recognised and isn't replaced by the platform. Added `ua_vs_platform`, which flags any disagreement between the UA, `navigator.platform` and UA-CH, plus Android claims on an x86 platform. The recorded sessions are now regression tests (`brave_linux_ua_switcher_sessions_are_caught`).
- **Detected by:** the human's manual testing. Reading the stored sessions in `state/probe.db` (`browser_json`) showed `platform: "Linux x86_64"` and `unmaskedRenderer: "Brave"` in every spoofed session.
