//! Table-driven contradiction-engine cases, plus in-process HTTP route tests.

use probe::engine::evaluate;
use probe::parse::infer_initial_ttl;
use probe::types::{
    BrowserReport, CheckStatus, HttpMeta, TcpFingerprint, UaData, Verdict, WebGlInfo, WebGpuInfo,
};
use std::net::Ipv4Addr;

const CHROME_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const SAFARI_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
const FF_LINUX: &str =
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
const CURL: &str = "curl/8.5.0";

const GPU_NVIDIA_D3D: &str =
    "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002503) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const GPU_APPLE: &str = "Apple M2";
const GPU_ADRENO: &str = "Adreno (TM) 640";
const GPU_INTEL_MESA: &str = "Mesa Intel(R) UHD Graphics 620 (KBL GT2)";
const GPU_SWIFTSHADER: &str =
    "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)";
const GPU_LLVMPIPE: &str = "llvmpipe (LLVM 17.0.6, 256 bits)";

fn wire(ttl: u8, mss: Option<u16>) -> TcpFingerprint {
    let initial = infer_initial_ttl(ttl);
    TcpFingerprint {
        src: Ipv4Addr::new(203, 0, 113, 7),
        src_port: 50000,
        dst_port: 443,
        ttl,
        inferred_initial_ttl: initial,
        hops: initial - ttl,
        window: 64240,
        mss,
        wscale: Some(7),
        sack_perm: true,
        timestamps: true,
        options_order: "M,S,T,N,W".into(),
        ip_id: 0,
        df: true,
        captured_at_unix_ms: 0,
    }
}

fn report(ua: &str, gpu: Option<&str>) -> BrowserReport {
    BrowserReport {
        user_agent: Some(ua.into()),
        webdriver: Some(false),
        webgl: gpu.map(|g| WebGlInfo {
            vendor: Some("WebKit".into()),
            renderer: Some("WebKit WebGL".into()),
            unmasked_vendor: Some("vendor".into()),
            unmasked_renderer: Some(g.into()),
        }),
        ..Default::default()
    }
}

fn http(ua: &str) -> HttpMeta {
    HttpMeta {
        user_agent_header: Some(ua.into()),
        accept_language: Some("en".into()),
    }
}

struct Case {
    name: &'static str,
    wire: Option<TcpFingerprint>,
    browser: BrowserReport,
    http: HttpMeta,
    check: &'static str,
    expect: CheckStatus,
}

fn c(
    name: &'static str,
    wire: Option<TcpFingerprint>,
    browser: BrowserReport,
    check: &'static str,
    expect: CheckStatus,
) -> Case {
    let ua = browser.user_agent.clone().unwrap_or_default();
    Case {
        name,
        wire,
        browser,
        http: http(&ua),
        check,
        expect,
    }
}

use CheckStatus::{Contradiction as C, Inconclusive as I, Pass as P};

fn cases() -> Vec<Case> {
    let w64 = || Some(wire(52, Some(1460)));
    let w128 = || Some(wire(117, Some(1460)));
    vec![
        // ---- os_ttl ----
        c(
            "chrome/windows ttl128",
            w128(),
            report(CHROME_WIN, Some(GPU_NVIDIA_D3D)),
            "os_ttl",
            P,
        ),
        c(
            "safari/mac ttl64",
            w64(),
            report(SAFARI_MAC, Some(GPU_APPLE)),
            "os_ttl",
            P,
        ),
        c(
            "chrome/android ttl64",
            w64(),
            report(CHROME_ANDROID, Some(GPU_ADRENO)),
            "os_ttl",
            P,
        ),
        c(
            "firefox/linux ttl64",
            w64(),
            report(FF_LINUX, Some(GPU_INTEL_MESA)),
            "os_ttl",
            P,
        ),
        c(
            "linux box claims windows",
            w64(),
            report(CHROME_WIN, Some(GPU_NVIDIA_D3D)),
            "os_ttl",
            C,
        ),
        c(
            "windows box claims mac",
            w128(),
            report(SAFARI_MAC, Some(GPU_APPLE)),
            "os_ttl",
            C,
        ),
        c(
            "ttl 255 appliance",
            Some(wire(250, Some(1460))),
            report(FF_LINUX, Some(GPU_INTEL_MESA)),
            "os_ttl",
            C,
        ),
        c(
            "no wire",
            None,
            report(CHROME_WIN, Some(GPU_NVIDIA_D3D)),
            "os_ttl",
            I,
        ),
        c("curl unknown os", w64(), report(CURL, None), "os_ttl", I),
        // ---- mss_tunnel ----
        c(
            "mss 1460",
            w64(),
            report(FF_LINUX, Some(GPU_INTEL_MESA)),
            "mss_tunnel",
            P,
        ),
        c(
            "mss 1452 pppoe",
            Some(wire(52, Some(1452))),
            report(FF_LINUX, None),
            "mss_tunnel",
            P,
        ),
        c(
            "mss 1420 mobile",
            Some(wire(52, Some(1420))),
            report(CHROME_ANDROID, None),
            "mss_tunnel",
            P,
        ),
        c(
            "mss 65495 loopback",
            Some(wire(64, Some(65495))),
            report(FF_LINUX, None),
            "mss_tunnel",
            P,
        ),
        c(
            "mss 1380 wireguard",
            Some(wire(52, Some(1380))),
            report(FF_LINUX, None),
            "mss_tunnel",
            C,
        ),
        c(
            "mss absent crafted",
            Some(wire(52, None)),
            report(FF_LINUX, None),
            "mss_tunnel",
            C,
        ),
        c("mss no wire", None, report(FF_LINUX, None), "mss_tunnel", I),
        // ---- gpu_software ----
        c(
            "real nvidia",
            w128(),
            report(CHROME_WIN, Some(GPU_NVIDIA_D3D)),
            "gpu_software",
            P,
        ),
        c(
            "swiftshader headless",
            w128(),
            report(CHROME_WIN, Some(GPU_SWIFTSHADER)),
            "gpu_software",
            C,
        ),
        c(
            "llvmpipe vm",
            w64(),
            report(FF_LINUX, Some(GPU_LLVMPIPE)),
            "gpu_software",
            C,
        ),
        c(
            "no gpu desktop",
            w128(),
            report(CHROME_WIN, None),
            "gpu_software",
            C,
        ),
        c("no gpu curl", w64(), report(CURL, None), "gpu_software", I),
        // ---- webdriver ----
        c(
            "webdriver false",
            w128(),
            report(CHROME_WIN, Some(GPU_NVIDIA_D3D)),
            "webdriver",
            P,
        ),
        c(
            "webdriver true",
            w128(),
            BrowserReport {
                webdriver: Some(true),
                ..report(CHROME_WIN, Some(GPU_NVIDIA_D3D))
            },
            "webdriver",
            C,
        ),
        // ---- gpu_os ----
        c(
            "d3d on windows",
            w128(),
            report(CHROME_WIN, Some(GPU_NVIDIA_D3D)),
            "gpu_os",
            P,
        ),
        c(
            "apple on mac",
            w64(),
            report(SAFARI_MAC, Some(GPU_APPLE)),
            "gpu_os",
            P,
        ),
        c(
            "d3d on claimed mac",
            w64(),
            report(SAFARI_MAC, Some(GPU_NVIDIA_D3D)),
            "gpu_os",
            C,
        ),
        c(
            "apple on claimed windows",
            w128(),
            report(CHROME_WIN, Some(GPU_APPLE)),
            "gpu_os",
            C,
        ),
    ]
}

#[test]
fn engine_table() {
    let mut failures = Vec::new();
    for case in cases() {
        let ev = evaluate(case.wire.as_ref(), &case.browser, &case.http);
        let got = ev
            .checks
            .iter()
            .find(|k| k.id == case.check)
            .unwrap_or_else(|| panic!("{}: no check {}", case.name, case.check));
        if got.status != case.expect {
            failures.push(format!(
                "{}: {} expected {:?}, got {:?} ({})",
                case.name, case.check, case.expect, got.status, got.detail
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn ua_header_vs_js() {
    let w = wire(117, Some(1460));
    let r = report(CHROME_WIN, Some(GPU_NVIDIA_D3D));
    let same = evaluate(Some(&w), &r, &http(CHROME_WIN));
    let diff = evaluate(Some(&w), &r, &http(FF_LINUX));
    let st = |e: &probe::engine::Evaluation| {
        e.checks
            .iter()
            .find(|k| k.id == "ua_header_vs_js")
            .map(|k| k.status)
    };
    assert_eq!(st(&same), Some(P));
    assert_eq!(st(&diff), Some(C));
}

#[test]
fn verdicts() {
    let clean = report(CHROME_WIN, Some(GPU_NVIDIA_D3D));
    let h = http(CHROME_WIN);
    assert_eq!(
        evaluate(Some(&wire(117, Some(1460))), &clean, &h).verdict,
        Verdict::Pass
    );
    assert_eq!(evaluate(None, &clean, &h).verdict, Verdict::Inconclusive);
    assert_eq!(
        evaluate(Some(&wire(52, Some(1460))), &clean, &h).verdict,
        Verdict::Contradiction
    );
    // A contradiction from the browser layer alone wins even without wire data.
    let headless = report(CHROME_WIN, Some(GPU_SWIFTSHADER));
    assert_eq!(
        evaluate(None, &headless, &h).verdict,
        Verdict::Contradiction
    );
}

#[test]
fn ua_data_overrides_ua_string() {
    // Chromium with a UA override that forgets UA-CH: uaData still says Linux.
    let mut r = report(CHROME_WIN, Some(GPU_INTEL_MESA));
    r.ua_data = Some(UaData {
        platform: Some("Linux".into()),
        mobile: Some(false),
        brands: vec![],
    });
    let ev = evaluate(Some(&wire(52, Some(1460))), &r, &http(CHROME_WIN));
    let k = ev.checks.iter().find(|k| k.id == "os_ttl").expect("os_ttl");
    assert_eq!(k.status, P, "{}", k.detail);
}

#[test]
fn webgpu_only_software_adapter_is_flagged() {
    let mut r = report(CHROME_WIN, None);
    r.webgpu = Some(WebGpuInfo {
        vendor: Some("google".into()),
        architecture: Some("swiftshader".into()),
        device: None,
        description: None,
    });
    let ev = evaluate(Some(&wire(117, Some(1460))), &r, &http(CHROME_WIN));
    let k = ev
        .checks
        .iter()
        .find(|k| k.id == "gpu_software")
        .expect("gpu_software");
    assert_eq!(k.status, C);
}

// ---------------------------------------------------------------------------------------
// HTTP routes, driven in-process with a fake ConnectInfo.
mod routes {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode};
    use probe::db::Db;
    use probe::routes::{router, AppState};
    use probe::store::Store;
    use std::net::SocketAddr;
    use std::time::Instant;
    use tower::ServiceExt;

    fn app(store: Store) -> axum::Router {
        router(AppState {
            store,
            db: Db::open_in_memory().expect("db"),
        })
    }

    fn req(method: &str, uri: &str, peer: &str, ua: &str, body: Body) -> Request<Body> {
        let peer: SocketAddr = peer.parse().expect("peer");
        let mut r = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("user-agent", ua)
            .body(body)
            .expect("request");
        r.extensions_mut().insert(ConnectInfo(peer));
        r
    }

    async fn json(resp: axum::response::Response) -> serde_json::Value {
        let b = to_bytes(resp.into_body(), 1 << 20).await.expect("body");
        serde_json::from_slice(&b).expect("json")
    }

    #[tokio::test]
    async fn windows_ua_from_linux_wire_is_contradiction() {
        let store = Store::new();
        let mut fp = wire(52, Some(1460));
        fp.src_port = 41000;
        store.insert(fp, Instant::now());
        let body = serde_json::json!({ "userAgent": CHROME_WIN, "webdriver": false });
        let resp = app(store)
            .oneshot(req(
                "POST",
                "/api/verify",
                "203.0.113.7:41000",
                CHROME_WIN,
                Body::from(body.to_string()),
            ))
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let v = json(resp).await;
        assert_eq!(v["verdict"], "CONTRADICTION");
        let os = v["checks"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["id"] == "os_ttl"))
            .expect("os_ttl");
        assert_eq!(os["status"], "contradiction");
        assert_eq!(v["wire"]["ttl"], 52);
    }

    #[tokio::test]
    async fn ipv6_peer_is_inconclusive_with_note() {
        let body = serde_json::json!({ "userAgent": FF_LINUX,
            "webgl": { "unmaskedRenderer": GPU_INTEL_MESA }, "webdriver": false });
        let resp = app(Store::new())
            .oneshot(req(
                "POST",
                "/api/verify",
                "[2001:db8::1]:5000",
                FF_LINUX,
                Body::from(body.to_string()),
            ))
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let v = json(resp).await;
        assert_eq!(v["verdict"], "INCONCLUSIVE");
        assert!(v["wire"].is_null());
        assert!(v["wireNote"].as_str().unwrap_or("").contains("IPv6"));
    }

    #[tokio::test]
    async fn one_megabyte_body_is_413() {
        let big = format!("{{\"userAgent\":\"{}\"}}", "a".repeat(1 << 20));
        let resp = app(Store::new())
            .oneshot(req(
                "POST",
                "/api/verify",
                "127.0.0.1:1",
                "x",
                Body::from(big),
            ))
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn wire_endpoint_hit_and_miss() {
        let store = Store::new();
        let mut fp = wire(64, Some(65495));
        fp.src = Ipv4Addr::LOCALHOST;
        fp.src_port = 40000;
        store.insert(fp, Instant::now());
        let a = app(store);
        let hit = a
            .clone()
            .oneshot(req(
                "GET",
                "/api/wire",
                "127.0.0.1:40000",
                "curl",
                Body::empty(),
            ))
            .await
            .expect("resp");
        assert_eq!(hit.status(), StatusCode::OK);
        assert_eq!(json(hit).await["mss"], 65495);
        let miss = a
            .oneshot(req(
                "GET",
                "/api/wire",
                "127.0.0.1:40001",
                "curl",
                Body::empty(),
            ))
            .await
            .expect("resp");
        assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn long_strings_truncated() {
        let body = serde_json::json!({ "userAgent": "x".repeat(4000) });
        let resp = app(Store::new())
            .oneshot(req(
                "POST",
                "/api/verify",
                "127.0.0.1:2",
                "x",
                Body::from(body.to_string()),
            ))
            .await
            .expect("resp");
        let v = json(resp).await;
        assert_eq!(v["browser"]["userAgent"].as_str().map(str::len), Some(512));
    }

    #[tokio::test]
    async fn static_assets() {
        let a = app(Store::new());
        let r = a
            .clone()
            .oneshot(req("GET", "/probe.js", "127.0.0.1:3", "x", Body::empty()))
            .await
            .expect("resp");
        assert_eq!(r.status(), StatusCode::OK);
        assert!(r.headers()["content-type"]
            .to_str()
            .unwrap_or("")
            .starts_with("application/javascript"));
        let r = a
            .oneshot(req("GET", "/", "127.0.0.1:3", "x", Body::empty()))
            .await
            .expect("resp");
        assert_eq!(r.status(), StatusCode::OK);
    }
}
