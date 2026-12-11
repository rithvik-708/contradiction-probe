//! Binary entry point: CLI, wiring, server startup (HTTP + optional HTTPS/ACME).

use anyhow::{Context, Result};
use clap::Parser;
use futures_util::StreamExt;
use probe::config::Config;
use probe::db::Db;
use probe::routes::{redirect_router, router, AppState};
use probe::sniffer::{default_route_iface, Sniffer};
use probe::store::Store;
use rustls_acme::caches::DirCache;
use rustls_acme::AcmeConfig;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

#[tokio::main]
async fn real_main() -> Result<()> {
    let cfg = Config::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_new(&cfg.log).context("invalid --log filter")?)
        .init();

    std::fs::create_dir_all(&cfg.state_dir)
        .with_context(|| format!("creating state dir {}", cfg.state_dir.display()))?;
    let db = Db::open(&cfg.state_dir.join("probe.db"))?;

    let store = Store::new();
    store.spawn_purge_task();

    let iface = match &cfg.iface {
        Some(i) => i.clone(),
        None => default_route_iface()?,
    };
    let ports = cfg.sniff_ports();
    let sniffer = Sniffer::open(&iface)?;
    tracing::info!(iface = sniffer.iface(), ?ports, "sniffer listening");
    sniffer.spawn(ports, store.clone())?;

    let app = router(AppState { store, db });

    match cfg.domain.clone() {
        None => serve_plain(&cfg, app).await,
        Some(domain) => serve_tls(&cfg, domain, app).await,
    }
}

/// Resolves on SIGTERM or Ctrl-C.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutdown signal received");
}

async fn serve_plain(cfg: &Config, app: axum::Router) -> Result<()> {
    let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, cfg.http_port()));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {addr}"))?;
    tracing::info!("serving http://localhost:{}", cfg.http_port());
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("http server")
}

async fn serve_tls(cfg: &Config, domain: String, app: axum::Router) -> Result<()> {
    let mut state = AcmeConfig::new([domain.clone()])
        .contact(cfg.acme_email.iter().map(|e| format!("mailto:{e}")))
        .cache(DirCache::new(cfg.state_dir.join("acme")))
        .directory_lets_encrypt(!cfg.acme_staging)
        .state();
    let acceptor = state.axum_acceptor(state.default_rustls_config());
    tokio::spawn(async move {
        while let Some(ev) = state.next().await {
            match ev {
                Ok(ok) => tracing::info!(event = ?ok, "acme"),
                Err(err) => tracing::error!(error = ?err, "acme"),
            }
        }
    });

    let https_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, cfg.https_port));
    let http_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, cfg.http_port()));
    // One handle per server (a Handle tracks a single listener), both fired by one signal.
    let https_handle: axum_server::Handle<SocketAddr> = axum_server::Handle::new();
    let http_handle: axum_server::Handle<SocketAddr> = axum_server::Handle::new();
    {
        let (a, b) = (https_handle.clone(), http_handle.clone());
        tokio::spawn(async move {
            shutdown_signal().await;
            a.graceful_shutdown(Some(SHUTDOWN_GRACE));
            b.graceful_shutdown(Some(SHUTDOWN_GRACE));
        });
    }

    tracing::info!(%domain, staging = cfg.acme_staging, "serving https on {https_addr}, redirect on {http_addr}");
    let https = axum_server::bind(https_addr)
        .acceptor(acceptor)
        .handle(https_handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());
    let http = axum_server::bind(http_addr)
        .handle(http_handle)
        .serve(redirect_router(domain, cfg.https_port).into_make_service());

    tokio::try_join!(async { https.await.context("https server") }, async {
        http.await.context("http redirect server")
    },)?;
    Ok(())
}
