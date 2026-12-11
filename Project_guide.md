# Project Guide: Cross-Layer Contradiction Probe

> **For Claude:** This is the build spec. Read it fully before writing code. Follow the milestones in order. Each milestone must have passing tests before you start the next one. When something here is ambiguous, pick the simplest option that still meets the acceptance criteria, and write the decision down in `DECISIONS.md`. Every real bug you hit goes into `BUGLOG.md` (see §12).

---

## 1. What we're building

A **single Rust binary** that runs on a public Linux VPS and does three things:

1. It **sniffs incoming TCP SYN packets** with a raw `AF_PACKET` socket and records the wire-level fingerprint of each new connection (IPv4 TTL, TCP window, MSS, TCP options).
2. It **serves a probe page**. The page's script collects browser-level claims (User-Agent, platform, timezone, WebGL/WebGPU renderer) and POSTs them back.
3. It **cross-checks the two layers** and returns a verdict, **PASS** or **CONTRADICTION**, that names the exact mismatch, e.g. *"UA claims Windows (expected initial TTL 128) but SYN arrived with TTL 52 → initial TTL 64 (Linux/macOS/Android)."*

A visitor opens the page and immediately sees their raw telemetry and the verdict. If they spoof their User-Agent, use a VPN or proxy, or run a headless browser, the page catches it live.

**Definition of done:** the binary is deployed on a VPS with HTTPS, and every row of the test matrix in §10 gives the expected result. The README explains the design and includes the eBPF upgrade path.

### Non-goals (do NOT build)
- Auth, user accounts, admin dashboards, or a CRUD UI
- Next.js/React or any frontend framework
- eBPF (v1 only describes it in the README)
- IPv6 sniffing (stretch only; see §9 on DNS)
- A reverse proxy, CDN, or load balancer in front of the binary
- Copying another product's branding, layout, or copy. The page gets its own original, minimal "raw telemetry readout" look.

---

## 2. Architecture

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

Correlation key: the **client's (src_ip, src_port)** as the kernel's sniffer saw it equals the **peer address** Axum sees for the same TCP connection. That holds only because nothing terminates TCP between the client and our process.

---

## 3. Repo layout

```
contradiction-probe/
├── Cargo.toml
├── README.md
├── DECISIONS.md
├── BUGLOG.md
├── src/
│   ├── main.rs          # CLI, wiring, server startup (HTTP + HTTPS)
│   ├── config.rs        # clap args
│   ├── sniffer.rs       # AF_PACKET socket + recv loop (Linux only)
│   ├── parse.rs         # pure fn: &[u8] -> Option<SynInfo>  (no I/O, heavily tested)
│   ├── store.rs         # DashMap wrapper + eviction task
│   ├── engine.rs        # pure fn: (Option<&TcpFingerprint>, &BrowserReport, &HttpMeta) -> Verdict
│   ├── ua.rs            # claimed-OS classification from UA / platform strings
│   ├── db.rs            # rusqlite setup + insert
│   ├── routes.rs        # axum handlers
│   └── assets.rs        # embedded index.html + probe.js
├── web/
│   ├── package.json     # only devDeps: typescript, esbuild
│   ├── tsconfig.json
│   ├── index.html
│   └── src/probe.ts
├── tests/
│   ├── fixtures/        # raw SYN packet bytes (hex) captured from real OSes
│   └── engine_cases.rs
└── deploy/
    ├── probe.service    # systemd unit
    └── deploy.sh        # build + scp + restart
```

---

## 4. Dependencies

Rust (edition 2021, stable). Check current docs for exact API versions; don't guess signatures.

| Crate | Purpose |
|---|---|
| `tokio` (full) | runtime |
| `axum` | HTTP server (use `into_make_service_with_connect_info::<SocketAddr>()`) |
| `axum-server` + `rustls-acme` | HTTPS with automatic Let's Encrypt (TLS-ALPN-01) inside the binary |
| `libc` | `socket(AF_PACKET, …)`, `recvfrom`, `sockaddr_ll` |
| `dashmap` | concurrent fingerprint store |
| `rusqlite` (feature `bundled`) | SQLite, no system lib needed |
| `serde`, `serde_json` | API types |
| `clap` (derive) | CLI flags |
| `tracing`, `tracing-subscriber` | logs |
| `anyhow`, `thiserror` | errors |
| `uuid` | session ids |
| `tower-http` | request body limit, optional compression |

Frontend: TypeScript compiled by **esbuild** into one minified `probe.js`. The Rust binary embeds it with `include_str!` (or `rust-embed`), so the deployed artifact really is one file. Commit `web/dist/probe.js` so `cargo build` works without Node installed.

Don't use `pnet` or `pcap`. Raw `libc` + hand-written parsing is the point of the demo.

---

## 5. Component specs

### 5.1 Sniffer (`sniffer.rs`)

- Open `socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP))`. **Use `SOCK_DGRAM`** so the kernel strips the link-layer header and the buffer starts at the IPv4 header. That avoids Ethernet/VLAN/loopback header differences.
- Bind to the interface from `--iface` (default: autodetect the interface that has the default route; allow `lo` for local dev) using `sockaddr_ll` with `sll_ifindex` from `if_nametoindex`.
- Run in a **dedicated `std::thread`**, not a tokio task, because it's a blocking `recvfrom` loop.
- Use `recvfrom` with a `sockaddr_ll` out-param. **Drop packets where `sll_pkttype == PACKET_OUTGOING`.**
- Pass each buffer to `parse::parse_syn(&buf[..n], &our_ports)`. On `Some`, insert into the store with `captured_at = Instant::now()` and a wall-clock timestamp.
- Optional optimisation (not required for v1): attach a classic BPF filter via `SO_ATTACH_FILTER` so the kernel drops non-SYN traffic early.
- On startup, if the socket fails with `EPERM`, exit with a clear message: *"needs CAP_NET_RAW: run `sudo setcap cap_net_raw,cap_net_bind_service=+ep ./probe` or use the systemd unit."*

### 5.2 Parser (`parse.rs`): pure, no I/O, 100% unit-tested

Input starts at the IPv4 header. Reject (return `None`) on any bounds failure; **never panic or index unchecked**.

**IPv4:**
| Field | Location |
|---|---|
| version | `buf[0] >> 4` must be `4` |
| IHL | `(buf[0] & 0x0F) * 4`, must be `>= 20` and `<= buf.len()` |
| total length | `u16 be @ 2..4` (clamp parsing to this, not `buf.len()`) |
| fragment offset | `u16 be @ 6..8 & 0x1FFF` must be `0` (skip fragments) |
| TTL | `buf[8]` |
| protocol | `buf[9]` must be `6` (TCP) |
| src / dst IP | `12..16` / `16..20` |

**TCP header starts at `IHL`, not at 20.** Packets with IP options exist, and this is the classic bug.
| Field | Location (relative to TCP start) |
|---|---|
| src / dst port | `0..2` / `2..4` (dst must be one of our ports) |
| data offset | `(b[12] >> 4) * 4`, must be `>= 20` and fit in the buffer |
| flags | `b[13]`: require `SYN (0x02)` set and `ACK (0x10)` clear |
| window | `u16 be @ 14..16` |
| options | bytes `20..data_offset` |

**TCP options loop:** kind `0` = EOL (stop), `1` = NOP (advance 1), else read `len = b[i+1]` and **stop if `len < 2` or it overruns** (malformed options must not loop forever). Extract:
- `2` MSS (len 4, `u16`)
- `3` Window scale (len 3, `u8`)
- `4` SACK-permitted
- `8` Timestamps (record presence only)
- Record the **ordered list of option kinds**, e.g. `"M,N,W,N,N,T,S"`. This is a p0f-style OS signature and costs nothing.

```rust
pub struct TcpFingerprint {
    pub src: Ipv4Addr, pub src_port: u16, pub dst_port: u16,
    pub ttl: u8, pub inferred_initial_ttl: u8, pub hops: u8,
    pub window: u16, pub mss: Option<u16>, pub wscale: Option<u8>,
    pub sack_perm: bool, pub timestamps: bool, pub options_order: String,
    pub ip_id: u16, pub df: bool,
    pub captured_at_unix_ms: u64,
}
```

**Inferred initial TTL** = the smallest of `{32, 64, 128, 255}` that is `>= observed`. `hops = initial - observed`.

### 5.3 Store (`store.rs`)

- `DashMap<(Ipv4Addr, u16), (TcpFingerprint, Instant)>`.
- **Don't evict at 30 s.** Browsers reuse keep-alive / HTTP/2 connections, so the POST can arrive minutes after that connection's SYN. Keep entries for **10 minutes since insert**, overwrite on a new SYN from the same (ip, port), and run a tokio interval task every 30 s to purge expired entries. Also cap the map size (e.g. 200k entries) to survive SYN floods.
- **Lookup race:** the handler might run before the sniffer thread has processed the SYN (it's unlikely but possible). On a miss, retry up to 5 times, 40 ms apart, before giving up.

### 5.4 HTTP server (`routes.rs`, `main.rs`)

Routes:
| Route | Behaviour |
|---|---|
| `GET /` | embedded `index.html` (inline or link `/probe.js`) |
| `GET /probe.js` | embedded JS, `Content-Type: application/javascript` |
| `POST /api/verify` | body = `BrowserReport` JSON. Look up the wire FP by peer addr, run the engine, insert into SQLite, return `VerifyResponse` |
| `GET /api/wire` | returns just this connection's `TcpFingerprint` (or 404 with an explanation). Lets `curl` users see something meaningful |
| `GET /healthz` | `ok` |

- Get the peer address via `ConnectInfo<SocketAddr>`. If it's IPv6 or an IPv4-mapped IPv6 address, normalise mapped addresses to IPv4. Real IPv6 → wire = `None`, which gives verdict `INCONCLUSIVE`.
- Also capture the **HTTP `User-Agent` header** and `Accept-Language` from the POST, because comparing them with the JS-reported values is a free extra check.
- **Request body limit: 16 KB.** Truncate every string field to 512 chars before storing.
- **TLS:** `--domain` enables HTTPS on :443 via `rustls-acme` (cache certs in `--state-dir`). Port 80 serves a 301 redirect to HTTPS, but **the sniffer watches both 80 and 443**. HTTPS is required because **`navigator.gpu` (WebGPU) only exists in secure contexts.**
- Without `--domain` (local dev), serve plain HTTP on `--http-port` (default 8080).
- Graceful shutdown on SIGTERM.

### 5.5 API types

```jsonc
// POST /api/verify request (BrowserReport)
{
  "userAgent": "...", "platform": "Win32",
  "uaData": { "platform": "Windows", "mobile": false, "brands": ["..."] } | null,
  "timezone": "Asia/Kolkata", "tzOffsetMin": -330,
  "languages": ["en-IN","en"],
  "screen": { "w": 1920, "h": 1080, "dpr": 1 },
  "hardwareConcurrency": 8,
  "webdriver": false,
  "webgl":  { "vendor": "...", "renderer": "...", "unmaskedVendor": "...", "unmaskedRenderer": "..." } | null,
  "webgpu": { "vendor": "...", "architecture": "...", "device": "...", "description": "..." } | null,
  "probeMs": 37
}
```

```jsonc
// response (VerifyResponse)
{
  "sessionId": "uuid",
  "verdict": "PASS" | "CONTRADICTION" | "INCONCLUSIVE",
  "wire": { /* TcpFingerprint */ } | null,
  "browser": { /* echoed BrowserReport */ },
  "http": { "userAgentHeader": "...", "acceptLanguage": "..." },
  "checks": [
    { "id": "os_ttl", "name": "OS vs TCP TTL",
      "status": "pass" | "contradiction" | "inconclusive",
      "wireValue": "TTL 52 → initial 64 (Linux/macOS/Android/iOS)",
      "browserValue": "Windows (from UA)",
      "detail": "UA claims Windows, which sends initial TTL 128; packet implies initial TTL 64." }
  ]
}
```

Verdict = `CONTRADICTION` if any check is `contradiction`. Otherwise `INCONCLUSIVE` if wire is `None`. Otherwise `PASS`.

### 5.6 SQLite (`db.rs`)

Single file at `--state-dir/probe.db`, opened once, behind `Arc<Mutex<Connection>>`. Run inserts in `spawn_blocking`. Enable `PRAGMA journal_mode=WAL`.

```sql
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,      -- unix ms
  client_ip TEXT NOT NULL,
  client_port INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  wire_json TEXT,                   -- NULL if no SYN matched
  browser_json TEXT NOT NULL,
  http_json TEXT NOT NULL,
  checks_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_created ON sessions(created_at);
```

### 5.7 Client probe (`web/src/probe.ts`)

- Runs on load, with no user interaction. Every collector is wrapped in `try/catch` and returns `null` on failure. The whole probe has a **2 s timeout**, so a slow WebGPU never blocks the POST.
- **WebGL:** create a canvas and get a `webgl` (fall back to `experimental-webgl`) context. Read `VENDOR`/`RENDERER`. If the `WEBGL_debug_renderer_info` extension exists, read `UNMASKED_VENDOR_WEBGL`/`UNMASKED_RENDERER_WEBGL`. (Firefox may return sanitised values. That's fine; record what you get.)
- **WebGPU:** `const a = await navigator.gpu?.requestAdapter()`. Read `a.info` (newer browsers) or fall back to `await a.requestAdapterInfo?.()`. Many fields may be empty, and that's fine.
- **uaData:** `navigator.userAgentData` (Chromium only); `platform`, `mobile`, `brands`.
- Record `performance.now()` delta as `probeMs`.
- POST to `/api/verify` with `fetch(..., { method: "POST", headers: {"Content-Type":"application/json"}, body })`.
- Render the response into the page (§5.8).

### 5.8 Page (`web/index.html`)

One original, minimal monospace "telemetry readout". No framework, plain DOM.
- Big verdict banner at the top: green **PASS**, red **CONTRADICTION**, grey **INCONCLUSIVE**.
- Three columns or stacked panels: **Wire layer** (TTL, inferred initial TTL, hops, window, MSS, wscale, option order), **Browser layer** (UA, platform, uaData, timezone, WebGL/WebGPU renderer, webdriver), **HTTP layer** (UA header).
- A checks table: name, wire value, browser value, status, detail.
- A "Raw JSON" `<details>` block with the full response.
- A "Re-run" button.
- A `<noscript>` message telling curl/no-JS users to hit `/api/wire`.
- Inline CSS < 3 KB. It must look fine on mobile.

---

## 6. Contradiction engine (`engine.rs`, `ua.rs`)

Pure functions with no I/O. Put the thresholds in `const`s at the top of the file.

### Claimed-OS classification (`ua.rs`)
Combine `userAgent`, `platform`, `uaData.platform` (prefer uaData when present):
- `Windows`: UA contains `Windows NT`, or platform `Win32`/`Win64`, or uaData `Windows`
- `Android`: `Android` (check **before** Linux)
- `iOS`: `iPhone` / `iPad` / `iPod`, or (`Macintosh` + `maxTouchPoints > 1` is optional)
- `macOS`: `Mac OS X` / `Macintosh` / platform `MacIntel`
- `ChromeOS`: `CrOS`
- `Linux`: `Linux` / `X11`
- `Unknown`: anything else (including curl)

Expected initial TTL: Windows → **128**. Linux / Android / macOS / iOS / ChromeOS → **64**.

### Check 1: `os_ttl`: OS vs TCP TTL
- wire `None` → `inconclusive`
- claimed `Unknown` → `inconclusive`
- inferred initial TTL ≠ expected → **`contradiction`**, e.g. *"UA claims Windows (initial TTL 128) but SYN implies initial TTL 64 → sender is likely Linux/macOS/Android, or traffic was re-originated by a proxy."*
- inferred `255` → `contradiction` with the detail *"initial TTL 255 is typical of network appliances / some BSDs, not a desktop browser OS"*
- else `pass`

This rule must work in **both directions**: a Linux box claiming Windows, and a Windows box claiming macOS.

### Check 2: `mss_tunnel`: MSS anomaly
Constants: `MSS_STANDARD = 1460`, `MSS_PPPOE = 1452`, `MSS_TUNNEL_THRESHOLD = 1400`.
- wire `None` → `inconclusive`
- MSS option **absent** → `contradiction`: *"SYN carries no MSS option. Real browser OS stacks always send one; this looks like a crafted/raw packet."*
- `mss >= 1452` → `pass` (Ethernet 1460, PPPoE 1452)
- `1400 <= mss < 1452` → `pass` with detail *"slightly reduced MSS: common on mobile carriers / DSL; weak tunnel signal"*. Don't flag; mobile users would be false positives.
- `mss < 1400` → **`contradiction`**: *"MSS {n} < 1400 implies encapsulation overhead (WireGuard/OpenVPN/IPsec/GRE)."*
- Note in the README: an MSS of exactly 1460 *behind* a VPN that terminates TCP (e.g. a SOCKS/HTTP proxy) won't trip this. That case is caught by Check 1 when the proxy's OS differs, and would be properly caught by the RTT check in the eBPF roadmap.

### Check 3: `gpu_software`: software renderer / VM / headless
Case-insensitive substring match over `webgl.unmaskedRenderer`, `webgl.renderer`, and `webgpu.*` joined:
`swiftshader`, `llvmpipe`, `softpipe`, `lavapipe`, `virtualbox`, `vmware`, `svga3d`, `parallels`, `microsoft basic render`, `basic render driver`, `mesa offscreen`.
- match → **`contradiction`**: *"Renderer '{r}' is a software rasteriser / virtual GPU → likely headless browser or VM."*
- `webgl == null && webgpu == null` and the UA claims a desktop browser → `contradiction`: *"no GPU context at all → headless or GPU-disabled automation."*
- else `pass`

### Bonus checks (cheap; add after the core 3 pass tests)
- `ua_header_vs_js`: the HTTP `User-Agent` header ≠ `navigator.userAgent` → contradiction (a sloppy UA switcher or injected script).
- `webdriver`: `navigator.webdriver === true` → contradiction.
- `gpu_os`: the renderer string contains `Direct3D` but the claimed OS isn't Windows, or contains `Apple M`/`Metal` but the claimed OS isn't macOS/iOS → contradiction.

### Tests (`tests/engine_cases.rs`)
Table-driven: at least one `pass` and one `contradiction` case per check, plus the `None`-wire and `Unknown`-OS cases. Use realistic UA strings for Chrome/Windows, Safari/macOS, Chrome/Android, and Firefox/Linux.

---

## 7. CLI / config

```
probe [OPTIONS]
  --iface <NAME>          interface to sniff (default: default-route iface)
  --domain <FQDN>         enable HTTPS + ACME for this domain
  --acme-email <EMAIL>    contact for Let's Encrypt (optional)
  --acme-staging          use LE staging (use while testing!)
  --http-port <N>         default 80 with --domain, else 8080
  --https-port <N>        default 443
  --state-dir <PATH>      default ./state (db + cert cache)
  --log <FILTER>          default info
```

---

## 8. Local development

- `cargo run -- --iface lo --http-port 8080`, then open `http://localhost:8080`. Loopback SYNs show up on `lo` with TTL 64, which proves the pipeline end to end.
- Give the dev binary the capability once per build:
  `sudo setcap cap_net_raw,cap_net_bind_service=+ep target/debug/probe`
  (**setcap is wiped on every rebuild.** Add a `just dev` / Makefile target that builds, then setcaps, then runs.)
- Note: WebGPU won't appear on plain HTTP except on `localhost`, which counts as a secure context.
- Capture parser fixtures: `sudo tcpdump -i any -w syn.pcap 'tcp[tcpflags] & tcp-syn != 0'`, then extract the IP-layer bytes to hex files under `tests/fixtures/`. Include at least one Linux SYN, one Windows SYN if available, and **one hand-crafted SYN with IP options (IHL > 5)** to prove the offset handling.

---

## 9. Deployment

**Rule #1: nothing in front of the binary.** No Cloudflare proxy (grey-cloud / DNS-only is fine), no Nginx, no Vercel, no cloud load balancer. A TCP-terminating proxy means the sniffer sees the proxy's SYN, not the user's.

1. **VPS:** any small Linux VM with a public IPv4 (Hetzner / DigitalOcean / AWS EC2). Ubuntu 24.04 LTS or Debian 12.
2. **DNS:** an `A` record for the domain. **Don't add an `AAAA` record.** Otherwise browsers connect over IPv6, which v1 doesn't sniff, and every result is `INCONCLUSIVE`.
3. **Build:** `cargo build --release --target x86_64-unknown-linux-gnu` (or build on the VPS). If the VPS has an old glibc, build there or use the `musl` target.
4. **User + dirs:** `useradd --system probe`, binary at `/opt/probe/probe`, state at `/var/lib/probe`.
5. **systemd** (`deploy/probe.service`):
   ```ini
   [Unit]
   Description=Cross-Layer Contradiction Probe
   After=network-online.target
   Wants=network-online.target

   [Service]
   User=probe
   ExecStart=/opt/probe/probe --domain probe.example.com --state-dir /var/lib/probe
   StateDirectory=probe
   AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
   CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   PrivateTmp=true
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```
6. **Firewall:** allow 22, 80, 443 inbound (ufw or the provider's firewall). AF_PACKET sees packets before netfilter, but the HTTP server still needs them allowed.
7. First run with `--acme-staging`, confirm it works, then remove the flag.
8. `deploy/deploy.sh`: build, scp the binary, `systemctl restart probe`, `curl -fsS https://DOMAIN/healthz`.

---

## 10. Acceptance test matrix

Claude: implement everything needed so that each row passes. Rows marked 👤 need the human to run them on real devices; list them in the final summary as "to verify manually".

| # | Scenario | Expected |
|---|---|---|
| 1 | `cargo test` | all parser + engine tests pass, no panics on fuzzed/truncated input |
| 2 | Local: Firefox/Chrome on Linux → `http://localhost:8080` | wire panel populated (TTL 64, MSS 65495 on lo), verdict PASS or explained |
| 3 | `curl https://DOMAIN/api/wire` | JSON fingerprint of curl's SYN |
| 4 | `curl -X POST /api/verify` with a Windows UA JSON body, from a Linux box | `os_ttl` = contradiction |
| 5 | 👤 Normal Chrome on Windows → live site | PASS |
| 6 | 👤 Normal browser on macOS/Linux/Android → live site | PASS |
| 7 | 👤 Linux/macOS browser + UA switcher claiming Windows | CONTRADICTION (`os_ttl`) |
| 8 | 👤 Any device through WireGuard/OpenVPN | CONTRADICTION (`mss_tunnel`) or noted reduced MSS |
| 9 | 👤 `chrome --headless=new` / Puppeteer / Playwright default | CONTRADICTION (`gpu_software` and/or `webdriver`) |
| 10 | Hit the site over IPv6 (if possible) | INCONCLUSIVE with a clear explanation, no crash |
| 11 | Send a 1 MB body to `/api/verify` | 413, server unaffected |

Also add a small **parser fuzz test** (proptest or a loop over random byte slices) asserting `parse_syn` never panics.

---

## 11. Milestones

**Day 1: wire layer**
1. Scaffold the repo and Cargo workspace; add `DECISIONS.md` and `BUGLOG.md`.
2. `parse.rs` + fixtures + tests (including the IHL > 5 case and malformed options).
3. `sniffer.rs` + `store.rs`. Log every captured SYN at `debug`.
4. Axum with `GET /api/wire` and `/healthz`. Verify locally on `lo` with curl.

**Day 2: browser layer + engine**
5. `web/src/probe.ts` + esbuild + embedded assets + `GET /`.
6. `ua.rs` + `engine.rs` + table tests.
7. `POST /api/verify` + SQLite + page rendering.
8. Bonus checks if time allows.

**Day 3: ship**
9. TLS via rustls-acme, systemd unit, deploy script.
10. Deploy, run the test matrix, fix issues.
11. README (§13).

---

## 12. Known pitfalls (read before coding)

- **IP header length:** the TCP header is at `IHL*4`, not at offset 20.
- **Big-endian:** every multi-byte field is network byte order. Use `u16::from_be_bytes`.
- **`htons(ETH_P_IP)`** is needed for the protocol argument of `socket()` **and** for `sll_protocol` in bind.
- **Outgoing packets:** AF_PACKET also sees our own outgoing traffic. Filter on `PACKET_OUTGOING` and on `SYN && !ACK`.
- **Capabilities:** `setcap` is lost on every rebuild/copy, and doesn't apply to binaries on `nosuid` mounts.
- **Keep-alive / HTTP/2:** the POST can ride on a connection opened minutes earlier. Hence the 10-minute retention.
- **NAT:** the client's source port as seen by us is the post-NAT port. That's fine because the sniffer and Axum both see the same post-NAT tuple. Document this in BUGLOG if it confuses you.
- **IPv4-mapped IPv6:** a dual-stack listener reports `::ffff:1.2.3.4`. Normalise before lookup.
- **Secure context:** no WebGPU over plain HTTP (except localhost).
- **Loopback MSS** is 65495, so don't "fix" the MSS rule because of local results.
- **ACME:** Let's Encrypt rate-limits production certs. Use `--acme-staging` while iterating.

**BUGLOG.md format.** For every real bug, add an entry with symptom → root cause → fix → how it was detected. Keep it honest and specific; the human will reuse one of these entries.

---

## 13. README requirements

1. One-paragraph pitch plus the live URL placeholder.
2. Architecture diagram (the ASCII one from §2 is fine).
3. **Why no reverse proxy:** explain TCP termination and the correlation key.
4. Each check: what it compares, its thresholds, known false positives (mobile MSS, corporate proxies, Windows behind a Linux NAT is still TTL 128 minus hops, which is fine).
5. How to run locally and how to deploy.
6. **"Next: eBPF TC upgrade"** section explaining:
   - Replace AF_PACKET with an **eBPF program on the TC ingress/egress hooks** (e.g. via `aya`). Parse SYN fields in the kernel and write them to a BPF hash map keyed by 4-tuple. That means no per-packet copy to userspace, and it scales to line rate.
   - **Handshake RTT:** timestamp the outgoing SYN-ACK at TC egress and the client's ACK at TC ingress. That's the kernel-measured RTT to whoever terminated TCP. Compare it with an application-layer RTT measured in JS (e.g. timing small fetches or a WebSocket ping). **Network RTT ≪ app RTT ⇒ a TCP-terminating proxy sits between the user and us.** This catches the SOCKS/HTTP proxy case that MSS misses.
   - Mention verifier constraints (bounded loops for TCP options, packet bounds checks) and why v1 deliberately shipped AF_PACKET first.
7. Limitations: IPv4 only, heuristics not proof, UA-CH reduction.

---

## 14. Working rules for Claude

- Keep the parser and engine **pure and tested**. All I/O lives in `sniffer.rs`, `db.rs`, and `routes.rs`.
- No `unwrap()` on anything derived from network input.
- `cargo clippy -- -D warnings` and `cargo fmt` must be clean at the end of each milestone.
- Don't add features outside this guide without noting them in `DECISIONS.md`.
- Don't run deployment steps that touch a real server or DNS without asking the human first. Prepare the scripts and tell the human what to run.
- At the end, output a summary listing: what passed, which 👤 matrix rows the human must verify, and the top 3 BUGLOG entries.
