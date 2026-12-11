//! Contradiction engine: cross-checks the wire layer against the browser's claims. Pure.

use crate::types::{BrowserReport, Check, CheckStatus, HttpMeta, TcpFingerprint, Verdict};
use crate::ua::{claimed_os, is_desktop_browser, ClaimedOs, OsSource};

// ---- thresholds -------------------------------------------------------------------------
pub const MSS_STANDARD: u16 = 1460;
pub const MSS_PPPOE: u16 = 1452;
pub const MSS_TUNNEL_THRESHOLD: u16 = 1400;
pub const APPLIANCE_TTL: u8 = 255;

/// Case-insensitive substrings that betray a software rasteriser or virtual GPU.
pub const SOFTWARE_GPU_MARKERS: &[&str] = &[
    "swiftshader",
    "llvmpipe",
    "softpipe",
    "lavapipe",
    "virtualbox",
    "vmware",
    "svga3d",
    "parallels",
    "microsoft basic render",
    "basic render driver",
    "mesa offscreen",
];

/// Case-sensitive markers tying a renderer string to an OS family.
pub const D3D_MARKER: &str = "Direct3D";
pub const APPLE_MARKERS: &[&str] = &["Apple M", "Metal"];
/// Mesa is the Linux / ChromeOS userspace GL driver; Windows, Apple and Android browsers
/// don't report it.
pub const LINUX_GPU_MARKERS: &[&str] = &["Mesa"];
/// Strings that never appear in a renderer on macOS / iOS: Apple has no native Vulkan,
/// and `/PCIe/SSE2` is how NVIDIA's Linux GLX driver names its renderer.
pub const NON_APPLE_GPU_MARKERS: &[&str] = &["Vulkan", "/PCIe/SSE2"];
/// Desktop-class GPUs that an Android phone or tablet won't report (they ship Adreno,
/// Mali, PowerVR, Xclipse, ...).
pub const DESKTOP_GPU_MARKERS: &[&str] = &[
    "GeForce",
    "Quadro",
    "Radeon",
    "Intel(R)",
    "Iris",
    "UHD Graphics",
    "/PCIe/SSE2",
];

/// SYN option layouts (p0f-style) per TCP stack family. Exact matches only: anything else
/// is "unrecognised" and the check is inconclusive rather than guessing.
/// Linux: MSS, then SACK+TS combined, then NOP+WS (or NOP-padded variants when TS/SACK off).
pub const LINUX_OPTION_LAYOUTS: &[&str] = &["M,S,T,N,W", "M,N,N,S,N,W", "M,N,N,T,N,W"];
/// Windows: timestamps off by default (`M,N,W,N,N,S`); `M,N,W,S,T` when enabled.
pub const WINDOWS_OPTION_LAYOUTS: &[&str] = &["M,N,W,N,N,S", "M,N,W,S,T"];
/// macOS / iOS (XNU): `M,N,W,N,N,T,S` followed by EOL padding.
pub const APPLE_OPTION_PREFIX: &str = "M,N,W,N,N,T,S";
// -----------------------------------------------------------------------------------------

pub struct Evaluation {
    pub verdict: Verdict,
    pub checks: Vec<Check>,
}

fn check(
    id: &str,
    name: &str,
    status: CheckStatus,
    wire_value: impl Into<String>,
    browser_value: impl Into<String>,
    detail: impl Into<String>,
) -> Check {
    Check {
        id: id.into(),
        name: name.into(),
        status,
        wire_value: wire_value.into(),
        browser_value: browser_value.into(),
        detail: detail.into(),
    }
}

/// Which OS families send a given initial TTL.
pub fn ttl_family(initial: u8) -> &'static str {
    match initial {
        32 => "legacy/embedded stack",
        64 => "Linux/macOS/Android/iOS",
        128 => "Windows",
        _ => "network appliance / some BSDs",
    }
}

fn wire_ttl_str(w: &TcpFingerprint) -> String {
    format!(
        "TTL {} → initial {} ({})",
        w.ttl,
        w.inferred_initial_ttl,
        ttl_family(w.inferred_initial_ttl)
    )
}

fn os_str(os: ClaimedOs, src: OsSource) -> String {
    format!("{} ({})", os.name(), src.label())
}

pub fn check_os_ttl(wire: Option<&TcpFingerprint>, os: ClaimedOs, src: OsSource) -> Check {
    const ID: &str = "os_ttl";
    const NAME: &str = "OS vs TCP TTL";
    let bv = os_str(os, src);
    let Some(w) = wire else {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            "no SYN captured",
            bv,
            "No wire fingerprint for this connection, so the TTL can't be compared.",
        );
    };
    let wv = wire_ttl_str(w);
    let Some(expected) = os.expected_initial_ttl() else {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            wv,
            bv,
            "The browser makes no recognisable OS claim, so there is nothing to compare the TTL with.",
        );
    };
    let got = w.inferred_initial_ttl;
    if got == APPLIANCE_TTL {
        return check(
            ID,
            NAME,
            CheckStatus::Contradiction,
            wv,
            bv,
            format!(
                "Initial TTL 255 is typical of network appliances / some BSDs, not a desktop browser OS; {} sends {expected}.",
                os.name()
            ),
        );
    }
    if got != expected {
        return check(
            ID,
            NAME,
            CheckStatus::Contradiction,
            wv,
            bv,
            format!(
                "UA claims {} (initial TTL {expected}) but SYN implies initial TTL {got} → sender is likely {}, or traffic was re-originated by a proxy.",
                os.name(),
                ttl_family(got)
            ),
        );
    }
    check(
        ID,
        NAME,
        CheckStatus::Pass,
        wv,
        bv,
        format!(
            "{} sends initial TTL {expected}; packet arrived after {} hop(s), consistent.",
            os.name(),
            w.hops
        ),
    )
}

pub fn check_mss(wire: Option<&TcpFingerprint>) -> Check {
    const ID: &str = "mss_tunnel";
    const NAME: &str = "MSS / tunnel overhead";
    const BV: &str = "—";
    let Some(w) = wire else {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            "no SYN captured",
            BV,
            "No wire fingerprint for this connection.",
        );
    };
    let Some(mss) = w.mss else {
        return check(
            ID,
            NAME,
            CheckStatus::Contradiction,
            "no MSS option",
            BV,
            "SYN carries no MSS option. Real browser OS stacks always send one; this looks like a crafted/raw packet.",
        );
    };
    let wv = format!("MSS {mss}");
    if mss >= MSS_PPPOE {
        let what = match mss {
            MSS_STANDARD => "standard Ethernet (1460)".to_string(),
            MSS_PPPOE => "PPPoE (1452)".to_string(),
            m if m > MSS_STANDARD => format!("{m} > 1460: jumbo frames or loopback"),
            m => format!("{m}: within normal range"),
        };
        return check(
            ID,
            NAME,
            CheckStatus::Pass,
            wv,
            BV,
            format!("MSS {what}; no encapsulation overhead."),
        );
    }
    if mss >= MSS_TUNNEL_THRESHOLD {
        return check(
            ID,
            NAME,
            CheckStatus::Pass,
            wv,
            BV,
            "Slightly reduced MSS: common on mobile carriers / DSL; weak tunnel signal.",
        );
    }
    check(
        ID,
        NAME,
        CheckStatus::Contradiction,
        wv,
        BV,
        format!(
            "MSS {mss} < {MSS_TUNNEL_THRESHOLD} implies encapsulation overhead (WireGuard/OpenVPN/IPsec/GRE)."
        ),
    )
}

/// Which kernel TCP stack produced a SYN, judged from its option layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackFamily {
    /// Linux kernel: desktop Linux, Android, ChromeOS.
    Linux,
    Windows,
    /// XNU: macOS, iOS, iPadOS.
    Apple,
    Unknown,
}

impl StackFamily {
    pub fn describe(self) -> &'static str {
        match self {
            StackFamily::Linux => "Linux kernel stack (Linux/Android/ChromeOS)",
            StackFamily::Windows => "Windows stack",
            StackFamily::Apple => "Apple XNU stack (macOS/iOS)",
            StackFamily::Unknown => "unrecognised stack",
        }
    }
}

/// Classify a SYN's option order. Pure.
pub fn stack_family(options_order: &str) -> StackFamily {
    if LINUX_OPTION_LAYOUTS.contains(&options_order) {
        StackFamily::Linux
    } else if WINDOWS_OPTION_LAYOUTS.contains(&options_order) {
        StackFamily::Windows
    } else if options_order == APPLE_OPTION_PREFIX
        || options_order.starts_with(&format!("{APPLE_OPTION_PREFIX},E"))
    {
        StackFamily::Apple
    } else {
        StackFamily::Unknown
    }
}

/// The stack family a claimed OS must produce.
pub fn expected_stack(os: ClaimedOs) -> Option<StackFamily> {
    match os {
        ClaimedOs::Windows => Some(StackFamily::Windows),
        ClaimedOs::MacOs | ClaimedOs::Ios => Some(StackFamily::Apple),
        ClaimedOs::Linux | ClaimedOs::Android | ClaimedOs::ChromeOs => Some(StackFamily::Linux),
        ClaimedOs::Unknown => None,
    }
}

/// Finer-grained than `os_ttl`: TTL only splits Windows (128) from everything else (64),
/// but the SYN option layout also separates Linux-kernel stacks from Apple's XNU.
pub fn check_os_tcp_options(wire: Option<&TcpFingerprint>, os: ClaimedOs, src: OsSource) -> Check {
    const ID: &str = "os_tcp_options";
    const NAME: &str = "OS vs TCP option layout";
    let bv = os_str(os, src);
    let Some(w) = wire else {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            "no SYN captured",
            bv,
            "No wire fingerprint for this connection, so the option layout can't be compared.",
        );
    };
    let fam = stack_family(&w.options_order);
    let wv = format!("{} → {}", w.options_order, fam.describe());
    let Some(expected) = expected_stack(os) else {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            wv,
            bv,
            "The browser makes no recognisable OS claim, so there is nothing to compare the option layout with.",
        );
    };
    if fam == StackFamily::Unknown {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            wv,
            bv,
            "Option layout doesn't match a known Linux, Windows or Apple default (tuned stack, BSD, or a middlebox rewrote it).",
        );
    }
    if fam != expected {
        return check(
            ID,
            NAME,
            CheckStatus::Contradiction,
            wv,
            bv,
            format!(
                "UA claims {}, which uses the {}, but this SYN has the option layout of the {} → OS spoofing, or traffic was re-originated by a proxy.",
                os.name(),
                expected.describe(),
                fam.describe()
            ),
        );
    }
    check(
        ID,
        NAME,
        CheckStatus::Pass,
        wv,
        bv,
        format!("{} produces exactly this option layout.", os.name()),
    )
}

/// Phones and tablets have touchscreens. A mobile claim with zero touch points is a desktop
/// browser with a UA switcher (DevTools device emulation does set touch points, so this
/// mostly catches extension-based switchers).
pub fn check_mobile_touch(r: &BrowserReport, os: ClaimedOs, src: OsSource) -> Check {
    const ID: &str = "mobile_touch";
    const NAME: &str = "Mobile claim vs touch support";
    let ua_ch_mobile = r.ua_data.as_ref().and_then(|u| u.mobile) == Some(true);
    let mobile_claim = os.is_mobile() || ua_ch_mobile;
    let tp = r.max_touch_points;
    let bv = format!(
        "{}, maxTouchPoints {}",
        if ua_ch_mobile && !os.is_mobile() {
            "mobile (from UA-CH)".to_string()
        } else {
            os_str(os, src)
        },
        tp.map_or_else(|| "not reported".to_string(), |n| n.to_string())
    );
    if !mobile_claim {
        return check(
            ID,
            NAME,
            CheckStatus::Pass,
            "—",
            bv,
            "Not a mobile claim; touch support is optional on desktops.",
        );
    }
    match tp {
        None => check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            "—",
            bv,
            "The probe did not report navigator.maxTouchPoints.",
        ),
        Some(0) => check(
            ID,
            NAME,
            CheckStatus::Contradiction,
            "—",
            bv,
            "Browser claims to be a phone/tablet but reports no touch support → a desktop browser with a spoofed mobile UA.",
        ),
        Some(_) => check(
            ID,
            NAME,
            CheckStatus::Pass,
            "—",
            bv,
            "Mobile claim with touch support, consistent.",
        ),
    }
}

/// All renderer strings the browser reported, joined for display / matching.
fn renderer_strings(r: &BrowserReport) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(g) = &r.webgl {
        v.extend(g.unmasked_renderer.iter().cloned());
        v.extend(g.renderer.iter().cloned());
    }
    if let Some(g) = &r.webgpu {
        for s in [&g.vendor, &g.architecture, &g.device, &g.description]
            .into_iter()
            .flatten()
        {
            v.push(s.clone());
        }
    }
    v.retain(|s| !s.trim().is_empty());
    v
}

fn primary_renderer(r: &BrowserReport) -> String {
    r.webgl
        .as_ref()
        .and_then(|g| g.unmasked_renderer.clone().or_else(|| g.renderer.clone()))
        .or_else(|| {
            r.webgpu
                .as_ref()
                .and_then(|g| g.description.clone().or_else(|| g.vendor.clone()))
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "none".into())
}

pub fn check_gpu_software(r: &BrowserReport, os: ClaimedOs) -> Check {
    const ID: &str = "gpu_software";
    const NAME: &str = "Software / virtual GPU";
    const WV: &str = "—";
    let bv = primary_renderer(r);
    for s in renderer_strings(r) {
        let l = s.to_ascii_lowercase();
        if SOFTWARE_GPU_MARKERS.iter().any(|m| l.contains(m)) {
            return check(
                ID,
                NAME,
                CheckStatus::Contradiction,
                WV,
                bv,
                format!(
                    "Renderer '{s}' is a software rasteriser / virtual GPU → likely headless browser or VM."
                ),
            );
        }
    }
    if r.webgl.is_none() && r.webgpu.is_none() {
        if is_desktop_browser(r, os) {
            return check(
                ID,
                NAME,
                CheckStatus::Contradiction,
                WV,
                bv,
                "No GPU context at all → headless or GPU-disabled automation.",
            );
        }
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            WV,
            bv,
            "No GPU information reported, and the client doesn't claim to be a desktop browser.",
        );
    }
    check(
        ID,
        NAME,
        CheckStatus::Pass,
        WV,
        bv,
        "Renderer looks like real GPU hardware.",
    )
}

pub fn check_ua_header(r: &BrowserReport, http: &HttpMeta) -> Check {
    const ID: &str = "ua_header_vs_js";
    const NAME: &str = "HTTP UA header vs navigator.userAgent";
    let hv = http.user_agent_header.clone().unwrap_or_default();
    let js = r.user_agent.clone().unwrap_or_default();
    if hv.is_empty() || js.is_empty() {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            if hv.is_empty() { "missing" } else { &hv },
            if js.is_empty() { "missing" } else { &js },
            "One side is missing, nothing to compare.",
        );
    }
    if hv.trim() == js.trim() {
        return check(
            ID,
            NAME,
            CheckStatus::Pass,
            "identical",
            "identical",
            "Header and script report the same User-Agent.",
        );
    }
    check(
        ID,
        NAME,
        CheckStatus::Contradiction,
        hv,
        js,
        "The User-Agent header differs from navigator.userAgent → a UA switcher that only patches one layer, or an injected script.",
    )
}

pub fn check_webdriver(r: &BrowserReport) -> Check {
    const ID: &str = "webdriver";
    const NAME: &str = "navigator.webdriver";
    match r.webdriver {
        Some(true) => check(
            ID,
            NAME,
            CheckStatus::Contradiction,
            "—",
            "true",
            "navigator.webdriver is true → the browser is under automation (WebDriver/CDP).",
        ),
        Some(false) => check(
            ID,
            NAME,
            CheckStatus::Pass,
            "—",
            "false",
            "Not flagged as automated.",
        ),
        None => check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            "—",
            "not reported",
            "The probe did not report navigator.webdriver.",
        ),
    }
}

pub fn check_gpu_os(r: &BrowserReport, os: ClaimedOs, src: OsSource) -> Check {
    const ID: &str = "gpu_os";
    const NAME: &str = "GPU API vs claimed OS";
    let bv = os_str(os, src);
    let rs = renderer_strings(r);
    if rs.is_empty() || os == ClaimedOs::Unknown {
        return check(
            ID,
            NAME,
            CheckStatus::Inconclusive,
            "—",
            bv,
            "Need both a renderer string and an OS claim.",
        );
    }
    for s in &rs {
        if s.contains(D3D_MARKER) && os != ClaimedOs::Windows {
            return check(
                ID,
                NAME,
                CheckStatus::Contradiction,
                s.clone(),
                bv,
                format!(
                    "Renderer uses Direct3D, which only exists on Windows, but the browser claims {}.",
                    os.name()
                ),
            );
        }
        if let Some(m) = APPLE_MARKERS.iter().find(|m| s.contains(**m)) {
            if !matches!(os, ClaimedOs::MacOs | ClaimedOs::Ios) {
                return check(
                    ID,
                    NAME,
                    CheckStatus::Contradiction,
                    s.clone(),
                    bv,
                    format!(
                        "Renderer mentions '{m}' (Apple silicon / Metal) but the browser claims {}.",
                        os.name()
                    ),
                );
            }
        }
        if let Some(m) = LINUX_GPU_MARKERS.iter().find(|m| s.contains(**m)) {
            if matches!(
                os,
                ClaimedOs::Windows | ClaimedOs::MacOs | ClaimedOs::Ios | ClaimedOs::Android
            ) {
                return check(
                    ID,
                    NAME,
                    CheckStatus::Contradiction,
                    s.clone(),
                    bv,
                    format!(
                        "Renderer uses the '{m}' driver, which only desktop Linux / ChromeOS browsers report, but the browser claims {}.",
                        os.name()
                    ),
                );
            }
        }
        if matches!(os, ClaimedOs::MacOs | ClaimedOs::Ios) {
            if let Some(m) = NON_APPLE_GPU_MARKERS.iter().find(|m| s.contains(**m)) {
                return check(
                    ID,
                    NAME,
                    CheckStatus::Contradiction,
                    s.clone(),
                    bv,
                    format!(
                        "Renderer mentions '{m}', which Apple platforms never report (no native Vulkan / Linux NVIDIA driver), but the browser claims {}.",
                        os.name()
                    ),
                );
            }
        }
        if os == ClaimedOs::Android {
            if let Some(m) = DESKTOP_GPU_MARKERS.iter().find(|m| s.contains(**m)) {
                return check(
                    ID,
                    NAME,
                    CheckStatus::Contradiction,
                    s.clone(),
                    bv,
                    format!(
                        "Renderer is a desktop GPU ('{m}'), but the browser claims Android (phones ship Adreno/Mali/PowerVR/Xclipse)."
                    ),
                );
            }
        }
    }
    check(
        ID,
        NAME,
        CheckStatus::Pass,
        primary_renderer(r),
        bv,
        "Graphics API is consistent with the claimed OS.",
    )
}

/// Run every check and derive the verdict.
pub fn evaluate(wire: Option<&TcpFingerprint>, r: &BrowserReport, http: &HttpMeta) -> Evaluation {
    let (os, src) = claimed_os(r);
    let checks = vec![
        check_os_ttl(wire, os, src),
        check_os_tcp_options(wire, os, src),
        check_mss(wire),
        check_gpu_software(r, os),
        check_ua_header(r, http),
        check_webdriver(r),
        check_gpu_os(r, os, src),
        check_mobile_touch(r, os, src),
    ];
    let verdict = verdict_for(wire.is_some(), &checks);
    Evaluation { verdict, checks }
}

pub fn verdict_for(have_wire: bool, checks: &[Check]) -> Verdict {
    if checks
        .iter()
        .any(|c| c.status == CheckStatus::Contradiction)
    {
        Verdict::Contradiction
    } else if !have_wire {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    }
}
