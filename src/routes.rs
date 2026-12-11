//! HTTP handlers.

use crate::assets::{INDEX_HTML, PROBE_JS};
use crate::db::{Db, SessionRow};
use crate::engine::evaluate;
use crate::store::{Key, Store};
use crate::types::{BrowserReport, HttpMeta, VerifyResponse};
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use tower_http::limit::RequestBodyLimitLayer;

pub const BODY_LIMIT: usize = 16 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub db: Db,
}

/// The lookup key for a peer, or `None` for a genuine IPv6 peer (not sniffed in v1).
/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) from a dual-stack listener is normalised.
pub fn peer_key(addr: SocketAddr) -> Option<Key> {
    match addr {
        SocketAddr::V4(a) => Some((*a.ip(), a.port())),
        SocketAddr::V6(a) => a.ip().to_ipv4_mapped().map(|ip| (ip, a.port())),
    }
}

const IPV6_NOTE: &str = "You connected over IPv6. v1 only sniffs IPv4 SYNs, so the wire layer is unavailable and the verdict is INCONCLUSIVE.";
const MISS_NOTE: &str = "No SYN was captured for this connection (ip, port). Either it was opened more than 10 minutes ago, the sniffer is watching a different interface, or something between you and the server terminated TCP (a proxy/CDN).";

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/probe.js", get(probe_js))
        .route("/healthz", get(healthz))
        .route("/api/wire", get(wire))
        .route("/api/verify", post(verify))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
        .with_state(state)
}

/// Port-80 app when HTTPS is enabled: everything 301s to HTTPS (healthz stays local).
pub fn redirect_router(domain: String, https_port: u16) -> Router {
    let host = if https_port == 443 {
        domain
    } else {
        format!("{domain}:{https_port}")
    };
    Router::new()
        .route("/healthz", get(healthz))
        .fallback(move |uri: Uri| {
            let host = host.clone();
            async move {
                let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
                Redirect::permanent(&format!("https://{host}{pq}"))
            }
        })
}

async fn index() -> impl IntoResponse {
    (no_store(), Html(INDEX_HTML))
}

async fn probe_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        )],
        PROBE_JS,
    )
}

async fn healthz() -> &'static str {
    "ok"
}

fn no_store() -> [(header::HeaderName, HeaderValue); 1] {
    [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))]
}

async fn wire(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>) -> Response {
    let Some(key) = peer_key(peer) else {
        return (
            StatusCode::NOT_FOUND,
            no_store(),
            Json(json!({ "error": "ipv6", "peer": peer.to_string(), "detail": IPV6_NOTE })),
        )
            .into_response();
    };
    match st.store.lookup(&key).await {
        Some(fp) => (no_store(), Json(fp)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            no_store(),
            Json(json!({ "error": "no_syn", "peer": peer.to_string(), "detail": MISS_NOTE })),
        )
            .into_response(),
    }
}

fn header_str(h: &HeaderMap, name: header::HeaderName) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

async fn verify(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(mut report): Json<BrowserReport>,
) -> Response {
    report.sanitize();
    let mut http = HttpMeta {
        user_agent_header: header_str(&headers, header::USER_AGENT),
        accept_language: header_str(&headers, header::ACCEPT_LANGUAGE),
    };
    http.sanitize();

    let key = peer_key(peer);
    let wire = match &key {
        Some(k) => st.store.lookup(k).await,
        None => None,
    };
    let wire_note = match (&key, &wire) {
        (None, _) => Some(IPV6_NOTE.to_string()),
        (Some(_), None) => Some(MISS_NOTE.to_string()),
        _ => None,
    };

    let eval = evaluate(wire.as_ref(), &report, &http);
    let resp = VerifyResponse {
        session_id: uuid::Uuid::new_v4().to_string(),
        verdict: eval.verdict,
        wire_note,
        wire,
        browser: report,
        http,
        checks: eval.checks,
    };

    let row = SessionRow {
        id: resp.session_id.clone(),
        created_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0),
        client_ip: key
            .map(|(ip, _)| ip.to_string())
            .unwrap_or_else(|| peer.ip().to_string()),
        client_port: peer.port(),
        verdict: resp.verdict.as_str().to_string(),
        wire_json: resp
            .wire
            .as_ref()
            .and_then(|w| serde_json::to_string(w).ok()),
        browser_json: serde_json::to_string(&resp.browser).unwrap_or_default(),
        http_json: serde_json::to_string(&resp.http).unwrap_or_default(),
        checks_json: serde_json::to_string(&resp.checks).unwrap_or_default(),
    };
    if let Err(e) = st.db.insert(row).await {
        tracing::error!(error = %e, "failed to persist session");
    }
    tracing::info!(peer = %peer, verdict = resp.verdict.as_str(), "verify");
    (no_store(), Json(resp)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    #[test]
    fn peer_key_normalises_mapped_v6() {
        let v4: SocketAddr = "1.2.3.4:5555".parse().expect("addr");
        assert_eq!(peer_key(v4), Some((Ipv4Addr::new(1, 2, 3, 4), 5555)));
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped(),
            5555,
            0,
            0,
        ));
        assert_eq!(peer_key(mapped), Some((Ipv4Addr::new(1, 2, 3, 4), 5555)));
        let real6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1, 0, 0));
        assert_eq!(peer_key(real6), None);
    }
}
