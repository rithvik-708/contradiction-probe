//! Shared API / domain types. Field names follow the JSON contract in Project_guide.md §5.5.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Wire-level fingerprint of one inbound TCP SYN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpFingerprint {
    pub src: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ttl: u8,
    pub inferred_initial_ttl: u8,
    pub hops: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_perm: bool,
    pub timestamps: bool,
    pub options_order: String,
    pub ip_id: u16,
    pub df: bool,
    /// Filled in by the sniffer (the parser is pure and leaves it at 0).
    pub captured_at_unix_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UaData {
    pub platform: Option<String>,
    pub mobile: Option<bool>,
    pub brands: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScreenInfo {
    pub w: Option<f64>,
    pub h: Option<f64>,
    pub dpr: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebGlInfo {
    pub vendor: Option<String>,
    pub renderer: Option<String>,
    pub unmasked_vendor: Option<String>,
    pub unmasked_renderer: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebGpuInfo {
    pub vendor: Option<String>,
    pub architecture: Option<String>,
    pub device: Option<String>,
    pub description: Option<String>,
}

/// What the page's script claims about the browser. Every field is optional so a
/// partially failing probe (or a hand-written curl body) still deserialises.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowserReport {
    pub user_agent: Option<String>,
    pub platform: Option<String>,
    pub ua_data: Option<UaData>,
    pub timezone: Option<String>,
    pub tz_offset_min: Option<i32>,
    pub languages: Vec<String>,
    pub screen: Option<ScreenInfo>,
    pub hardware_concurrency: Option<u32>,
    pub max_touch_points: Option<u32>,
    pub webdriver: Option<bool>,
    pub webgl: Option<WebGlInfo>,
    pub webgpu: Option<WebGpuInfo>,
    pub probe_ms: Option<f64>,
}

pub const MAX_FIELD_LEN: usize = 512;
const MAX_LIST_LEN: usize = 32;

fn trunc(s: &mut Option<String>) {
    if let Some(v) = s {
        trunc_str(v);
    }
}

fn trunc_str(v: &mut String) {
    if v.len() > MAX_FIELD_LEN {
        let mut cut = MAX_FIELD_LEN;
        while !v.is_char_boundary(cut) {
            cut -= 1;
        }
        v.truncate(cut);
    }
}

fn trunc_list(l: &mut Vec<String>) {
    l.truncate(MAX_LIST_LEN);
    l.iter_mut().for_each(trunc_str);
}

impl BrowserReport {
    /// Truncate every string to `MAX_FIELD_LEN` bytes (on a char boundary) and cap lists.
    pub fn sanitize(&mut self) {
        trunc(&mut self.user_agent);
        trunc(&mut self.platform);
        trunc(&mut self.timezone);
        trunc_list(&mut self.languages);
        if let Some(u) = &mut self.ua_data {
            trunc(&mut u.platform);
            trunc_list(&mut u.brands);
        }
        if let Some(g) = &mut self.webgl {
            trunc(&mut g.vendor);
            trunc(&mut g.renderer);
            trunc(&mut g.unmasked_vendor);
            trunc(&mut g.unmasked_renderer);
        }
        if let Some(g) = &mut self.webgpu {
            trunc(&mut g.vendor);
            trunc(&mut g.architecture);
            trunc(&mut g.device);
            trunc(&mut g.description);
        }
    }
}

/// Facts taken from the HTTP request itself, not from the script.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpMeta {
    pub user_agent_header: Option<String>,
    pub accept_language: Option<String>,
}

impl HttpMeta {
    pub fn sanitize(&mut self) {
        trunc(&mut self.user_agent_header);
        trunc(&mut self.accept_language);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Contradiction,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub id: String,
    pub name: String,
    pub status: CheckStatus,
    pub wire_value: String,
    pub browser_value: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Pass,
    Contradiction,
    Inconclusive,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Contradiction => "CONTRADICTION",
            Verdict::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub session_id: String,
    pub verdict: Verdict,
    /// Why the wire layer is missing, if it is (IPv6, no SYN seen, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire_note: Option<String>,
    pub wire: Option<TcpFingerprint>,
    pub browser: BrowserReport,
    pub http: HttpMeta,
    pub checks: Vec<Check>,
}
