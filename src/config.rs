//! Command-line configuration.

use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "probe",
    version,
    about = "Cross-layer contradiction probe: TCP SYN fingerprint vs browser claims"
)]
pub struct Config {
    /// Interface to sniff (default: the interface carrying the default route)
    #[arg(long)]
    pub iface: Option<String>,

    /// Enable HTTPS + ACME (Let's Encrypt, TLS-ALPN-01) for this domain
    #[arg(long)]
    pub domain: Option<String>,

    /// Contact email for Let's Encrypt
    #[arg(long)]
    pub acme_email: Option<String>,

    /// Use the Let's Encrypt staging directory (use while testing!)
    #[arg(long)]
    pub acme_staging: bool,

    /// Plain-HTTP port (default 80 with --domain, else 8080)
    #[arg(long)]
    pub http_port: Option<u16>,

    /// HTTPS port
    #[arg(long, default_value_t = 443)]
    pub https_port: u16,

    /// Directory for the SQLite db and certificate cache
    #[arg(long, default_value = "./state")]
    pub state_dir: PathBuf,

    /// Log filter (tracing EnvFilter syntax)
    #[arg(long, default_value = "info")]
    pub log: String,
}

impl Config {
    pub fn http_port(&self) -> u16 {
        self.http_port
            .unwrap_or(if self.domain.is_some() { 80 } else { 8080 })
    }

    /// Destination ports the sniffer records SYNs for.
    pub fn sniff_ports(&self) -> Vec<u16> {
        let mut v = vec![self.http_port()];
        if self.domain.is_some() && !v.contains(&self.https_port) {
            v.push(self.https_port);
        }
        v
    }
}
