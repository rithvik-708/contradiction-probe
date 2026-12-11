# Decisions

Calls made where `Project_guide.md` was ambiguous or silent. Newest last.

1. **Every `BrowserReport` field is optional** (`#[serde(default)]`). A partially failing probe or a hand-written `curl` body still deserialises, and the engine treats missing data as *inconclusive*, never as a 400.
2. **Extra response field `wireNote`** (omitted when there is wire data). It explains *why* the wire layer is empty: IPv6 peer, no SYN within 10 min, or a TCP-terminating proxy. The page shows it in place of the wire panel. This is needed for matrix row 10.
3. **Extra request field `maxTouchPoints`.** It's used only to reclassify `Macintosh` + touch → iPadOS (the optional rule in §6). Without it, iPads claiming "macOS" would still pass `os_ttl` (both send 64), but `gpu_os` would be wrong.
4. **`gpu_software` returns `inconclusive`, not `pass`, when there is no GPU info and the client doesn't claim to be a desktop browser** (curl, mobile, unknown). The guide only defines the desktop case. "Pass" would overstate what we know.
5. **UA-CH (`uaData.platform`) beats the UA string** for the OS claim, as §6 says. A Chromium UA switcher that forgets UA-CH is therefore judged on its real platform. A UA-vs-UA-CH mismatch check would be a cheap future addition; it isn't built (not in the guide).
6. **The listener binds `0.0.0.0` (IPv4 only).** v1 sniffs only IPv4, and §9 says not to publish AAAA records. `peer_key` still normalises `::ffff:a.b.c.d` in case someone later binds `[::]`, and real IPv6 peers get `INCONCLUSIVE` (tested in `tests/engine_cases.rs`).
7. **Parser fixtures are synthesised, not captured.** No live capture of a Windows/macOS SYN was available while building. The hex files were built byte-for-byte from documented stack defaults with valid checksums, and each says so in its header comment. Replace them with `tcpdump` captures when convenient (§8).
8. **The sniffed ports are `http_port` (+ `https_port` with `--domain`).** Locally that's just 8080.
9. **HTTP-port redirect server keeps `/healthz` local**, so a plain `curl http://host/healthz` works without TLS.
10. **One `axum_server::Handle` per listener** (HTTPS and the :80 redirect), both triggered by the same SIGTERM. 10 s grace.
11. **ACME uses TLS-ALPN-01 via `rustls-acme`, with the cert cache in `--state-dir/acme`.** `--acme-email` becomes a `mailto:` contact.
12. **Integration tests drive the axum `Router` in-process** with `tower::ServiceExt::oneshot` and a manually inserted `ConnectInfo`, so the 413 / IPv6 / verify paths are tested without raw-socket privileges. `tower` is a dev-dependency only.
13. **The frontend renders with `textContent` only.** Every displayed value (UA, renderer, headers) is attacker-controlled, so no `innerHTML` anywhere.
14. **The duplicate guide was removed.** `Project_Guide.md` and `Project_guide.md` differed only by a trailing blank line. `Project_guide.md` was kept.
15. **Added a `Makefile`** (the guide says "`just dev` / Makefile"): `make dev` builds, then setcaps, then runs on `lo:8080`. Also `make web`, `test`, `lint`, `release`.

## v0.2: closing the "TTL 64" gap

`os_ttl` only separates Windows (128) from everything else (64). A Linux box spoofing
macOS, iPhone or Android therefore passed every check. Three checks were added (outside the
original guide, hence recorded here):

16. **`os_tcp_options`** compares the claimed OS with the SYN's option layout. It matches
    exact, well-known layouts only (Linux, Windows, Apple XNU). An unrecognised layout is
    `inconclusive`, never a guess. Window size isn't used: it varies too much with tuning
    and path (65495 on loopback, 64240/65535 elsewhere).
17. **`gpu_os` extended in the reverse direction** with marker lists that only *exclude*
    an OS; they never require one. Mesa means Linux/ChromeOS, so it's flagged on
    Windows/Apple/Android claims. `Vulkan` or `/PCIe/SSE2` is flagged on Apple claims.
    Desktop GPU brands are flagged on Android claims. Intel/AMD/NVIDIA "OpenGL Engine"
    strings are left alone on macOS because Intel Macs really report them. Matching stays
    case-sensitive, like the existing D3D/Apple markers.
18. **`mobile_touch`**: a mobile claim with `maxTouchPoints == 0` is a contradiction. Desktop
    claims `pass` (touch is optional on desktops). A missing value is `inconclusive`.
19. **The `wire()` test helper now emits the option layout matching its TTL family.** An
    honest-user test asserts zero non-pass checks for 8 realistic OS/GPU combinations, to
    guard against false positives from these heuristics.
