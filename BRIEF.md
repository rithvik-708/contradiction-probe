# Project Brief: Cross-Layer Contradiction Probe

**Repository:** https://github.com/rithvik-708/contradiction-probe · **Version:** 0.3.0 · **Language:** Rust (+ a small TypeScript probe)

## 1. The idea in one paragraph

A browser can lie about itself: User-Agent switchers, VPNs, headless automation. But its
**TCP SYN packet** is produced by the operating system's kernel, before any JavaScript or
HTTP exists, and is much harder to fake. This project is a **single Rust binary** that
captures every incoming SYN with a raw `AF_PACKET` socket, serves a probe page that reports
what the browser *claims* (UA, platform, UA-CH, timezone, WebGL/WebGPU GPU, webdriver), and
**cross-checks the two layers**. The visitor immediately sees **PASS**, **CONTRADICTION**
(with the exact mismatch spelled out) or **INCONCLUSIVE**. Example verdict:

> *UA claims Windows (initial TTL 128) but SYN implies initial TTL 64 → sender is likely Linux/macOS/Android/iOS, or traffic was re-originated by a proxy.*

## 2. Architecture

```
 client SYN ──► NIC ──► AF_PACKET socket (dedicated thread, raw libc, no pcap)
                          │ hand-written IPv4/TCP parser: TTL, window, MSS, wscale, option order
                          ▼
                 DashMap<(client IP, client port), fingerprint>   (10-min retention, 200k cap)
                          ▲
 client HTTPS ──► Axum ───┘ lookup by the *same* (IP, port) the HTTP connection came from
                   GET /            → embedded probe page + JS
                   POST /api/verify → contradiction engine → SQLite → JSON verdict
                   GET /api/wire    → raw SYN fingerprint (works from curl)
```

The correlation key is the client's **(IP, port)**, which the sniffer and the web server
both see for the same TCP connection. That only holds if **nothing terminates TCP in
between**, which is why TLS is served from inside the binary (automatic Let's Encrypt via
`rustls-acme`) and no Nginx or CDN sits in front.

Design rules that were kept throughout:
- **Pure core, I/O at the edges.** The packet parser and the contradiction engine are pure
  functions with no I/O. Sockets, HTTP and SQLite live in separate modules.
- **No `unwrap()` on network input.** Every packet read is bounds-checked. The parser is
  fuzzed with proptest (thousands of random and truncated packets, plus every truncated
  prefix of every fixture).
- **One deployable file.** HTML and minified JS are compiled into the binary.
- **Least privilege.** It needs only `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE`. The systemd
  unit grants exactly those, with `ProtectSystem=strict`.

## 3. The ten checks

| # | Check | Compares | Catches |
|---|---|---|---|
| 1 | `os_ttl` | claimed OS ↔ initial IP TTL (Windows 128, Unix-family 64, 255 appliances) | Linux/Mac pretending to be Windows and vice versa; proxies |
| 2 | `os_tcp_options` | claimed OS ↔ SYN option layout (Linux `M,S,T,N,W` · Windows `M,N,W,N,N,S` · Apple `M,N,W,N,N,T,S,E`) | Linux pretending to be macOS/iPhone, Mac pretending to be Linux/Android |
| 3 | `mss_tunnel` | MSS option (<1400 ⇒ encapsulation; absent ⇒ crafted packet) | WireGuard/OpenVPN/IPsec tunnels, raw-socket tools |
| 4 | `gpu_software` | GPU renderer ↔ software rasterisers / virtual GPUs | Headless Chrome (SwiftShader), VMs (llvmpipe, VMware, VirtualBox) |
| 5 | `gpu_os` | GPU driver/API ↔ claimed OS (Direct3D, Metal, Mesa, Vulkan, desktop GPUs on "phones") | Spoofed OS whose real GPU gives it away |
| 6 | `ua_header_vs_js` | HTTP `User-Agent` header ↔ `navigator.userAgent` | Switchers that patch only one layer |
| 7 | `webdriver` | `navigator.webdriver` | Selenium / Puppeteer / Playwright defaults |
| 8 | `mobile_touch` | phone/tablet claim ↔ `maxTouchPoints` | Desktop browser with a mobile UA |
| 9 | `ua_vs_platform` | UA ↔ `navigator.platform` ↔ UA-CH; Android claim ↔ ARM platform | UA switchers, which almost never patch `navigator.platform` |
| 10 | (verdict) | any contradiction ⇒ CONTRADICTION; no SYN ⇒ INCONCLUSIVE; else PASS | |

Every threshold is a named constant, and each check's known false positives are documented
in the README.

## 4. How the work progressed

| Stage | What was done |
|---|---|
| **v0.1: core build** (per the project guide) | Parser, sniffer, store, engine (checks 1, 3–7), routes, SQLite, TypeScript probe and page, HTTPS/ACME, systemd unit, deploy script, Makefile, README/DECISIONS/BUGLOG. Verified live on loopback. |
| **v0.2: closing the "TTL 64" gap** | Manual testing showed that only *Windows* spoofs were caught: TTL can't tell Linux, macOS, iOS and Android apart (all 64). Added `os_tcp_options`, extended `gpu_os` in the reverse direction, and added `mobile_touch`. Verified live: Linux claiming macOS / iPhone / Android → CONTRADICTION. |
| **v0.3: Brave + BlackBerry findings** | More manual testing in **Brave** showed BlackBerry and Android spoofs still passing. Reading the stored sessions found the cause (BUGLOG #5) and added `ua_vs_platform` plus BlackBerry recognition. The tester's real sessions became regression tests. |

## 5. Results

**Automated:** `cargo test` → **48 passed, 0 failed**. `cargo fmt`, `cargo clippy -D warnings` and `tsc --noEmit` are all clean.
- 24 unit tests: parser (IP options, fragments, malformed options, truncation), 3 fuzzers, UA classification, store eviction/race, SQLite, address normalisation.
- 8 fixture tests: Linux, Windows, macOS, loopback, WireGuard and an **IP-options (IHL=6)** SYN. Each fixture's option layout maps to the right OS family.
- 16 engine and HTTP tests, including 60 table cases. Among them:
  - an **honest-user test** asserting zero false alarms for Windows, Apple-silicon Mac, Intel Mac, iPhone, Android, Linux (Intel and NVIDIA) and ChromeOS;
  - **replayed real spoofing sessions**;
  - in-process HTTP tests: 1 MB body → 413, IPv6 → INCONCLUSIVE, strings truncated to 512 chars.

**Live, on a Linux laptop (real packets captured on loopback):**

| Scenario | Result |
|---|---|
| `curl /api/wire` | TTL 64 → initial 64, MSS 65495, options `M,S,T,N,W` (exactly as expected for loopback) |
| Claim **Windows** | CONTRADICTION (`os_ttl`, `os_tcp_options`) |
| Claim **macOS** | CONTRADICTION (`os_tcp_options`, `gpu_os`), even though the TTL matches |
| Claim **iPhone / iPad** | CONTRADICTION (`os_tcp_options`, `gpu_os`, `mobile_touch`) |
| Claim **Android** | CONTRADICTION (`gpu_os`; in Brave, `ua_vs_platform`) |
| Claim **BlackBerry 9900 / PlayBook / BB10** (Brave) | PASS in v0.2 → **CONTRADICTION in v0.3** (`ua_vs_platform`) |
| Honest Linux browser | **PASS**, no false alarms |
| 1 MB request body | 413, server unaffected |
| SIGTERM | graceful shutdown, exit 0 |

## 6. The Android / Linux-kernel limitation (and what BlackBerry really is)

**Android runs the Linux kernel, so its SYN is the same as desktop Linux:** TTL 64, the
same option layout, the same defaults. A Linux laptop pretending to be an Android phone
therefore **cannot be detected from the network layer alone**. This is a physical limit
of the approach, not a bug. The same applies to ChromeOS ↔ Linux.

The probe still catches the *usual* ways of faking it, from the browser layer:
- the **real GPU** shows through (Mesa / Intel / NVIDIA on a "phone") → `gpu_os`;
- **`navigator.platform`** still says `Linux x86_64`, but real Android phones are ARM (`Linux armv8l` / `aarch64`) → `ua_vs_platform`;
- **no touchscreen** on a claimed phone → `mobile_touch`.

A careful spoofer who patches *all* of those (platform, touch points, and a GPU-masking
browser such as Brave) would pass. That residual case is documented rather than hidden.
The planned eBPF upgrade (§8) adds a timing signal that doesn't depend on OS claims at all.

**BlackBerry is a different case.** BlackBerry OS 7, the PlayBook and BB10 are **not
Linux**: the PlayBook and BB10 run QNX. When BlackBerry spoofs initially passed, the cause
was a classification bug (the unrecognised UA fell back to the real `navigator.platform`),
not the kernel. It's fixed in v0.3. Only the later Android-based BlackBerry phones (KEYone,
Priv) are Linux-kernel devices, and they're handled like any Android phone.

## 7. Engineering log highlights (full list in `BUGLOG.md`)

1. **False PASS for unrecognised UAs.** The OS claim silently fell back to the real `navigator.platform`. Found through the tester's Brave sessions, diagnosed from the SQLite log, and fixed with a new check plus regression tests.
2. **Shared shutdown handle.** A shutdown handle was shared between the HTTPS and HTTP listeners. Caught by reading the `axum-server` source instead of guessing the API; each listener now has its own handle.
3. **Loopback duplicate packets.** `AF_PACKET` sees each loopback packet twice (outgoing and incoming). Filtering `PACKET_OUTGOING` was confirmed live: each SYN is logged exactly once.

## 8. What's next

- **Deploy** to a public VPS. The binary, systemd unit and `deploy.sh` are ready. The requirements are an A record only (no AAAA) and nothing proxied in front. Then run the real-device matrix: Windows/macOS/Android browsers, a VPN (MSS), and headless Chrome.
- **eBPF TC upgrade.** Parse SYNs in the kernel at line rate, and measure **handshake RTT** (SYN-ACK → ACK) against a JavaScript-measured RTT. A large gap reveals a TCP-terminating proxy, which also catches proxy VPNs that MSS can't see.
- Replace the synthesised Windows/macOS packet fixtures with real `tcpdump` captures.

## 9. Run it

```sh
git clone https://github.com/rithvik-708/contradiction-probe && cd contradiction-probe
make dev                       # build, grant CAP_NET_RAW (sudo), serve on http://localhost:8080
curl localhost:8080/api/wire   # your own SYN fingerprint
make test                      # 48 tests
```
