# Cross-Layer Contradiction Probe

A single Rust binary that compares what a browser *says* about itself with what its
**TCP SYN packet** gives away. It sniffs every incoming SYN with a raw `AF_PACKET` socket
and records the TTL, window, MSS and TCP option order. It serves a probe page that reports
User-Agent, platform, UA-CH, timezone and WebGL/WebGPU renderer. Then it cross-checks the
two layers. A Linux box with a "Windows" UA switcher, a VPN tunnel that shrinks the MSS, or
a headless Chrome rendering on SwiftShader all show up live as a **CONTRADICTION** that
names the exact mismatch.

**Live:** `https://<your-domain>` (placeholder)

## Status at a glance

| Area | State |
|---|---|
| Wire layer (AF_PACKET sniffer, IPv4/TCP parser, store) | ✅ built, unit + fuzz tested, verified live on loopback |
| Browser layer (TypeScript probe, embedded page) | ✅ built, type-checked, served from the binary |
| Contradiction engine (10 checks) | ✅ built, 60 table cases + honest-user / real-session regression / route tests, verified live |
| HTTPS (in-binary ACME), systemd unit, deploy script | ✅ written, ⏳ not yet deployed to a VPS |
| Real-device matrix (rows 5–9) | ⏳ pending deployment |

## What was built

A submission summary is in [`BRIEF.md`](BRIEF.md). Work followed the milestones in [`Project_guide.md`](Project_guide.md). Design choices
are in [`DECISIONS.md`](DECISIONS.md), and real bugs in [`BUGLOG.md`](BUGLOG.md).

**Day 1: wire layer**
- `parse.rs`: a hand-written, allocation-light IPv4 + TCP parser. The TCP header starts at
  `IHL*4`, not 20. It clamps to the IP total length, skips fragments, and has a bounded TCP
  option walk that stops on `len < 2` or overrun. It records the p0f-style option order
  (`M,S,T,N,W`), and infers the initial TTL as the smallest of {32, 64, 128, 255} ≥ observed.
  No unchecked indexing: proptest runs 4,000 random and 4,000 plausible-header inputs
  through it, plus every truncation of every fixture.
- `sniffer.rs`: raw `libc` `socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP))`, bound by
  ifindex, on a dedicated OS thread. It drops `PACKET_OUTGOING`, autodetects the
  default-route interface from `/proc/net/route`, and gives a clear `CAP_NET_RAW` hint on
  EPERM.
- `store.rs`: `DashMap<(Ipv4Addr,u16), _>` with 10-minute retention (keep-alive/HTTP/2), a
  30 s purge task, a 200k cap against SYN floods, and a 5 × 40 ms lookup retry for the
  sniffer/handler race.

**Day 2: browser layer + engine**
- `web/src/probe.ts` (esbuild → 4.6 KB `dist/probe.js`, committed). It collects UA,
  platform, UA-CH, timezone, languages, screen, cores, touch points, webdriver, WebGL
  (incl. unmasked renderer) and WebGPU adapter info. Every collector is fail-safe and the
  probe is capped at 2 s. Rendering uses `textContent` only.
- `web/index.html`: an original monospace "telemetry readout". Verdict banner, wire /
  browser / HTTP panels, checks table, raw JSON, re-run button, `<noscript>` hint. Under 2 KB
  of CSS, and responsive.
- `ua.rs` + `engine.rs`: the three core checks (`os_ttl`, `mss_tunnel`, `gpu_software`)
  plus all three bonus checks (`ua_header_vs_js`, `webdriver`, `gpu_os`). All thresholds
  are `const`s.
- `routes.rs` + `db.rs`: `GET /`, `/probe.js`, `/healthz`, `/api/wire`, `POST /api/verify`.
  16 KB body limit, strings truncated to 512 chars, IPv4-mapped IPv6 normalised, every
  session persisted to SQLite (WAL) on the blocking pool.

**Day 3: ship (prepared)**
- `main.rs`: plain HTTP for dev; with `--domain`, HTTPS via `rustls-acme` (TLS-ALPN-01,
  cert cache in `--state-dir/acme`) plus a :80 → HTTPS redirect. The sniffer watches both
  ports. Graceful shutdown on SIGTERM.
- `deploy/probe.service` (least-privilege ambient caps, `ProtectSystem=strict`),
  `deploy/deploy.sh` (build → scp → atomic swap → restart → health poll), `Makefile`.

## Results

### Automated (`cargo test`): 48 passed, 0 failed

| Suite | Tests | Covers |
|---|---|---|
| `src/` unit tests | 24 | parser (IP options, padding/truncation, malformed options, wrong ports/protocols/fragments), 3 proptest fuzzers, UA classification, store eviction + retry race, SQLite insert, IPv4-mapped normalisation, route-table parsing |
| `tests/parse_fixtures.rs` | 8 | Linux, Windows, macOS, loopback, WireGuard and **IHL=6 (IP options)** SYN fixtures; every truncated prefix returns `None`; each fixture's option layout classifies to the right stack family |
| `tests/engine_cases.rs` | 16 | 60 table cases (pass + contradiction per check, both TTL directions, TTL 255, MSS absent/1380/1420/1452/65495, SwiftShader/llvmpipe, no-GPU desktop, D3D-on-Mac, Apple-on-Windows, Linux/Apple/Windows option layouts in every spoofing direction, Mesa/Vulkan/NVIDIA-GLX/desktop-GPU vs claimed OS, mobile claims with and without touch), **no false positives for honest Windows / Apple-silicon Mac / Intel Mac / iPhone / Android / Linux (Mesa + NVIDIA) / ChromeOS users**, Linux spoofing macOS/iPhone/Android caught despite a matching TTL, **replayed real Brave + UA-switcher sessions (BlackBerry 9900, PlayBook, BB10, Android, BlackBerry KEYone, iPhone, Mac) all caught**, Android "Desktop site" mode not flagged, verdict logic, UA-CH precedence, and in-process HTTP tests: Windows-UA-over-Linux-SYN, IPv6 → INCONCLUSIVE, **1 MB → 413**, truncation, static assets |

`cargo fmt --check`, `cargo clippy --all-targets -D warnings` and `tsc --noEmit` are all clean.

### Live run on loopback (real AF_PACKET capture)

The binary ran with `cap_net_raw` on `lo:8080` and was driven with `curl`:

| Matrix row | Request | Observed |
|---|---|---|
| 2 / 3 | `GET /api/wire` | `ttl 64 → initial 64, hops 0, window 65495, mss 65495, wscale 10, options M,S,T,N,W, df` |
| 4 | `POST /api/verify`, Chrome-on-Windows UA, from Linux | **CONTRADICTION**: `os_ttl`: *"UA claims Windows (initial TTL 128) but SYN implies initial TTL 64 → sender is likely Linux/macOS/Android/iOS, or traffic was re-originated by a proxy."* Other 5 checks pass. |
| — | `POST /api/verify`, honest Firefox-on-Linux UA | **PASS** (6/6 checks pass) |
| 11 | 1 MB POST | **413**; `/healthz` still `ok` afterwards |
| — | `GET /`, `GET /probe.js` | 200 `text/html`, 200 `application/javascript` |
| — | SQLite | both sessions persisted with the correct verdict, IP and port |
| — | SIGTERM | graceful shutdown, exit 0 |
| — | no capability | exits 1 with the `needs CAP_NET_RAW: …setcap…` hint |

### Live run: spoofing from a Linux laptop (v0.2+)

The same loopback SYN (`TTL 64`, options `M,S,T,N,W`) was presented with different OS
claims. `os_ttl` passes in every row, which is exactly the gap the newer checks close:

| Claimed OS | Verdict | Caught by |
|---|---|---|
| macOS | **CONTRADICTION** | `os_tcp_options` (Linux layout, not Apple XNU), `gpu_os` (Mesa) |
| iPhone | **CONTRADICTION** | `os_tcp_options`, `gpu_os`, `mobile_touch` |
| Android | **CONTRADICTION** | `gpu_os` (Mesa); TCP layout legitimately matches (Android *is* Linux) |
| Linux (honest) | **PASS** | all checks pass |

Manual testing in **Brave** with a UA switcher then exposed two more gaps. Brave masks the
WebGL renderer as `"Brave"`, so the GPU checks go blind. And BlackBerry UAs were
unrecognised, so the OS claim silently fell back to the real `navigator.platform`
(`BUGLOG.md` #5). v0.3 adds `ua_vs_platform` and BlackBerry classification. All of those
recorded sessions are now regression tests and come back **CONTRADICTION**.

The debug log showed each SYN **exactly once**, which confirms that loopback's duplicate
outgoing copy is filtered.

### Still to verify (needs a deployed instance / real devices)

| # | Scenario | Expected |
|---|---|---|
| 2 | Real Firefox/Chrome → `http://localhost:8080` (page rendering) | PASS, wire panel populated |
| 5 | Chrome on Windows → live site | PASS |
| 6 | macOS / Linux / Android browser → live site | PASS |
| 7 | Linux/macOS + UA switcher claiming Windows | CONTRADICTION (`os_ttl`) |
| 8 | Through WireGuard / OpenVPN | CONTRADICTION (`mss_tunnel`) or a reduced-MSS note |
| 9 | `chrome --headless=new` / Puppeteer / Playwright | CONTRADICTION (`gpu_software` and/or `webdriver`) |

## Architecture

```
            ┌──────────────── Linux VPS (public IP, no proxy) ───────────────┐
 client ──► │ NIC ──► AF_PACKET socket (sniffer thread)                      │
   SYN      │            │ parse IPv4+TCP, keep only SYN && !ACK to our ports │
            │            ▼                                                   │
            │   DashMap<(Ipv4Addr,u16), TcpFingerprint>  (TTL eviction task) │
            │            ▲                                                   │
            │            │ lookup by ConnectInfo<SocketAddr>                 │
 client ──► │ Axum (tokio) ── GET /            → probe page (embedded)       │
  HTTPS     │              ── POST /api/verify → engine → SQLite → JSON      │
            │              ── GET /api/wire    → wire fingerprint only       │
            └────────────────────────────────────────────────────────────────┘
```

| Module | Role | I/O? |
|---|---|---|
| `parse.rs` | `&[u8] → Option<TcpFingerprint>`: IPv4 + TCP + options, bounds-checked, fuzzed | pure |
| `ua.rs` | claimed OS from UA / `navigator.platform` / UA-CH | pure |
| `engine.rs` | `(wire, browser, http) → checks + verdict`, thresholds as `const`s | pure |
| `sniffer.rs` | `socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP))`, blocking `recvfrom` loop on its own thread | yes |
| `store.rs` | `DashMap` keyed by client `(ip, port)`, 10-min retention, 200k cap, retrying lookup | memory |
| `routes.rs` / `db.rs` | axum handlers, SQLite (WAL) on the blocking pool | yes |
| `web/src/probe.ts` | browser collectors + renderer, compiled by esbuild and embedded with `include_str!` | — |

The deployed artifact is one file: the HTML and the minified JS are compiled into the binary.

## Why there is no reverse proxy

The correlation key is the client's **(source IP, source port)**. The sniffer reads it from
the SYN, and axum reads the same pair from `ConnectInfo` for the same TCP connection. That
only works if **our kernel terminates the client's TCP connection**. Put Nginx, Cloudflare
(orange cloud), a cloud load balancer or Vercel in front, and the SYN we see comes from the
proxy: wrong IP, wrong port, and the proxy's OS fingerprint. So TLS is terminated inside the
binary (`rustls-acme`, TLS-ALPN-01). DNS must be a plain A record (grey-cloud is fine), with
**no AAAA**, because v1 only sniffs IPv4.

NAT is fine. Both the sniffer and axum see the same post-NAT tuple.

## The checks

Verdict: `CONTRADICTION` if any check contradicts. Otherwise `INCONCLUSIVE` if no SYN was
matched. Otherwise `PASS`.

| id | Compares | Rule | Known false positives / blind spots |
|---|---|---|---|
| `os_ttl` | claimed OS vs inferred initial TTL | Initial TTL = smallest of {32, 64, 128, 255} ≥ observed. Windows → 128. Linux/macOS/iOS/Android/ChromeOS → 64. Mismatch → contradiction. 255 → contradiction (appliance/BSD). Works both directions. | A **TCP-terminating corporate proxy** re-originates the SYN with *its* OS's TTL. That's flagged, which is arguably correct. Windows behind a Linux NAT router is still 128 − hops → fine, because NAT doesn't reset TTL. |
| `mss_tunnel` | MSS option | Absent → contradiction (crafted packet). ≥1452 → pass (1460 Ethernet, 1452 PPPoE, 65495 loopback). 1400–1451 → pass with a "weak tunnel signal" note. **<1400 → contradiction** (WireGuard/OpenVPN/IPsec/GRE). | Mobile carriers and DSL often clamp to 1400–1440, which is why that band passes. A **SOCKS/HTTP proxy VPN** that terminates TCP produces a clean 1460 and isn't caught here; `os_ttl` catches it if the proxy's OS differs, and the eBPF RTT check (below) would catch it properly. |
| `gpu_software` | WebGL/WebGPU renderer strings | Case-insensitive match on `swiftshader`, `llvmpipe`, `softpipe`, `lavapipe`, `virtualbox`, `vmware`, `svga3d`, `parallels`, `microsoft basic render`, `basic render driver`, `mesa offscreen` → contradiction. No GPU context at all + desktop UA → contradiction. | Real users with hardware acceleration disabled, or in a VDI/VM, are flagged. Firefox's `resistFingerprinting` sanitises renderers (generic strings pass). |
| `ua_header_vs_js` | HTTP `User-Agent` vs `navigator.userAgent` | not equal → contradiction | Extensions that patch only one layer (the point of the check). |
| `webdriver` | `navigator.webdriver` | `true` → contradiction | Stealth plugins hide it, so this only catches lazy automation. |
| `gpu_os` | renderer API vs claimed OS | `Direct3D` on non-Windows. `Apple M`/`Metal` on non-Apple. **`Mesa`** (Linux/ChromeOS GL driver) on a claimed Windows/macOS/iOS/Android. **`Vulkan` or `/PCIe/SSE2`** (NVIDIA Linux GLX) on a claimed macOS/iOS. **Desktop GPU** (`GeForce`, `Quadro`, `Radeon`, `Intel(R)`, `Iris`, `UHD Graphics`) on a claimed Android. Any of these → contradiction. | Intel/AMD/NVIDIA *OpenGL Engine* strings on Intel Macs are legitimate and not flagged. Firefox sanitises renderers, which lowers detection but doesn't cause false positives. A rare x86 Android tablet with Intel graphics would be flagged. |
| `os_tcp_options` | claimed OS vs SYN option layout | Exact p0f-style layouts. **Linux kernel** (Linux/Android/ChromeOS): `M,S,T,N,W`, `M,N,N,S,N,W`, `M,N,N,T,N,W`. **Windows**: `M,N,W,N,N,S`, `M,N,W,S,T`. **Apple XNU** (macOS/iOS): `M,N,W,N,N,T,S[,E…]`. Claimed family ≠ observed family → contradiction. Unrecognised layout → inconclusive. | It splits the "TTL 64" group that `os_ttl` can't, so it catches Linux claiming macOS/iPhone and Mac claiming Linux/Android. It can't separate Linux from Android (same kernel). A TCP-terminating proxy, or a middlebox that rewrites options, triggers it, just like `os_ttl`. Tuned stacks (`sysctl` timestamps/SACK off in unusual combos) fall to inconclusive. |
| `mobile_touch` | mobile claim vs `navigator.maxTouchPoints` | Claims Android/iOS (or UA-CH `mobile: true`) with `maxTouchPoints == 0` → contradiction. Desktop claims always pass. | DevTools device emulation sets touch points, so this mainly catches extension UA switchers. BlackBerry is exempt (BB OS 7 had keyboard-only devices). Not reported → inconclusive. |
| `ua_vs_platform` | User-Agent vs `navigator.platform` vs UA-CH platform | Any two that name OS families that differ (Windows / Apple / Linux-kernel / BlackBerry) → contradiction. An Android claim with an x86 `navigator.platform` (`Linux x86_64`) → contradiction, because Android phones are ARM (`Linux armv8l`/`aarch64`). | UA switchers and DevTools custom UAs usually leave `navigator.platform` untouched, so this needs no GPU info and works in Brave/Firefox. Android **emulators** (x86) are flagged. Android "Desktop site" mode (X11 UA + ARM platform) correctly passes. |

## Run locally

```sh
make web          # only if you changed web/src/probe.ts (dist/probe.js is committed)
make dev          # cargo build → sudo setcap cap_net_raw,cap_net_bind_service → run on lo:8080
# open http://localhost:8080  (localhost is a secure context, so WebGPU works)
curl localhost:8080/api/wire   # your curl SYN: TTL 64, MSS 65495 on lo
make test lint
```

`setcap` is wiped on every rebuild, which is why `make dev` re-applies it. Without the
capability, the binary exits with
`needs CAP_NET_RAW: run sudo setcap cap_net_raw,cap_net_bind_service=+ep ./probe or use the systemd unit.`

Flags: `--iface` (default: interface of the default route), `--domain`, `--acme-email`,
`--acme-staging`, `--http-port` (80 with `--domain`, else 8080), `--https-port` (443),
`--state-dir` (`./state`), `--log` (`info`).

## Deploy

1. Any small VPS with a public IPv4 (Ubuntu 24.04 / Debian 12). Firewall: allow 22, 80, 443.
2. DNS: **A record only**, proxied off.
3. On the VPS, once: `useradd --system --no-create-home probe && mkdir -p /opt/probe`, copy
   `deploy/probe.service` to `/etc/systemd/system/`, set your domain in `ExecStart` (add
   `--acme-staging` for the first run), then `systemctl enable probe`.
4. From your machine: `HOST=root@VPS DOMAIN=probe.example.com ./deploy/deploy.sh`. It
   builds a release binary, copies it, restarts the service and polls `/healthz`. If the
   VPS's glibc is older than your build machine's, build on the VPS or use
   `TARGET=x86_64-unknown-linux-musl`.
5. Once staging certs work, remove `--acme-staging` and restart. Let's Encrypt rate-limits
   production certificates.

The unit grants only `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` as ambient capabilities, so no
`setcap` is needed on the server.

## Next: eBPF TC upgrade

v1 copies every IPv4 packet on the interface to userspace, then throws away everything
that isn't a SYN to our ports. That's fine for a demo and simple to reason about. The
production version moves the wire layer into the kernel:

- **TC ingress/egress programs (e.g. via `aya`) replace `AF_PACKET`.** The classifier
  parses IPv4 + TCP in the kernel, and for SYNs to our ports writes the fingerprint
  (TTL, window, MSS, wscale, option order) into a `BPF_MAP_TYPE_LRU_HASH` keyed by the
  4-tuple. Userspace looks entries up by key when a request arrives. There's no per-packet
  copy, the LRU map evicts by itself, and it keeps up at line rate.
- **Handshake RTT.** At **TC egress**, timestamp our SYN-ACK (`bpf_ktime_get_ns`). At **TC
  ingress**, timestamp the client's final ACK. The difference is the kernel-measured RTT to
  *whoever terminated the client side of TCP*. Compare it with an **application-layer RTT**
  measured from JS (a few tiny `fetch`es, or a WebSocket ping/pong). If **network RTT ≪
  app RTT**, a TCP-terminating proxy is relaying between the user and us. That catches the
  SOCKS/HTTP-proxy VPN case that the MSS check misses.
- **Verifier constraints.** The TCP option walk must be a **bounded loop** (at most 40 option
  bytes, so `for i in 0..40` with an early break). Every packet read needs an explicit
  `data + off + len <= data_end` check that the verifier can see, and variable IHL offsets
  have to be masked/clamped so the verifier can prove they're in range.
- **Why AF_PACKET shipped first:** it needs no kernel version matrix or BTF, no loader, and
  no verifier fights. The parser is an ordinary pure Rust function with unit and fuzz
  tests. The kernel version can reuse the same parsing rules and the same test fixtures.

## Limitations

- **A Linux machine posing as Android, with every JS API patched, can't be caught on the
  network layer.** Android runs the Linux kernel, so its SYN (TTL 64, `M,S,T,N,W`) is
  byte-for-byte the same family as desktop Linux. The probe catches the *usual* way of doing
  it (UA switcher → `ua_vs_platform`; real GPU → `gpu_os`), but a careful spoofer who also
  fakes `navigator.platform` to `Linux armv8l`, sets touch points and masks the GPU (e.g.
  Brave) passes. The same goes for ChromeOS ↔ Linux. **BlackBerry** is different: BB OS 7,
  PlayBook and BB10 are *not* Linux (BB10/PlayBook are QNX). They're caught by
  `ua_vs_platform`, and the wire checks are inconclusive because there's no reliable TTL or
  option-layout reference for those stacks. Android-based BlackBerry phones (KEYone, Priv)
  are ordinary Android.
- **Privacy browsers blind the GPU checks.** Brave reports the renderer as `"Brave"`, and
  Firefox `resistFingerprinting` sanitises it. GPU checks then pass (no evidence), they don't
  flag.
- **Bot / crawler UAs** (e.g. `Googlebot`) name no OS, so the OS checks fall back to
  `navigator.platform`. Verifying a crawler claim needs reverse-DNS, which is out of scope.

- **IPv4 only.** IPv6 peers get `INCONCLUSIVE` with an explanation. Don't publish AAAA.
- **Heuristics, not proof.** TTL and MSS are defaults that a determined client can change
  (`sysctl net.ipv4.ip_default_ttl`, MSS clamping). The probe raises the cost of lying
  consistently across layers; it doesn't make lying impossible.
- **UA reduction / UA-CH.** Chromium freezes the UA string (`Windows NT 10.0` for Win 11,
  `Intel Mac OS X 10_15_7` for every macOS), so only the OS *family* is meaningful. UA-CH
  is preferred when present.
- Parser fixtures in `tests/fixtures/` are synthesised from documented stack defaults (see
  `DECISIONS.md` #7). Swap in real `tcpdump` captures when possible.
