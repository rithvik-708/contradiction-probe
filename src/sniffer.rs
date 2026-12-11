//! Raw AF_PACKET SYN sniffer (Linux only). Runs on a dedicated OS thread.

use crate::parse::parse_syn;
use crate::store::Store;
use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const CAP_HINT: &str = "needs CAP_NET_RAW: run `sudo setcap cap_net_raw,cap_net_bind_service=+ep ./probe` or use the systemd unit.";

const ETH_P_IP: u16 = libc::ETH_P_IP as u16;
const BUF_LEN: usize = 65_536;

/// Interface that carries the default IPv4 route, from /proc/net/route.
pub fn default_route_iface() -> Result<String> {
    let table = std::fs::read_to_string("/proc/net/route").context("reading /proc/net/route")?;
    default_iface_from_route_table(&table).context("no default IPv4 route found; pass --iface")
}

/// Pure helper: first iface whose Destination is 00000000 and Mask 00000000.
pub fn default_iface_from_route_table(table: &str) -> Option<String> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() > 7 && f[1] == "00000000" && f[7] == "00000000").then(|| f[0].to_string())
    })
}

pub struct Sniffer {
    fd: OwnedFd,
    iface: String,
}

impl Sniffer {
    /// Open and bind the socket. Fails with a clear capability hint on EPERM.
    pub fn open(iface: &str) -> Result<Self> {
        let proto_be = ETH_P_IP.to_be();
        // SAFETY: plain syscall; return value checked.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, proto_be as i32) };
        if raw < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
                bail!("AF_PACKET socket: {e}. {CAP_HINT}");
            }
            return Err(e).context("socket(AF_PACKET, SOCK_DGRAM)");
        }
        // SAFETY: `raw` is a fresh, owned, valid fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let c_iface = CString::new(iface).context("interface name contains NUL")?;
        // SAFETY: valid NUL-terminated string.
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            bail!(
                "unknown interface {iface:?}: {}",
                io::Error::last_os_error()
            );
        }

        // SAFETY: sockaddr_ll is plain-old-data; zeroed is a valid value.
        let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = proto_be; // htons(ETH_P_IP) here too, not just in socket()
        sll.sll_ifindex = ifindex as i32;
        // SAFETY: pointer/len describe `sll`.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context(format!("bind AF_PACKET to {iface}"));
        }
        Ok(Self {
            fd,
            iface: iface.to_string(),
        })
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    /// Spawn the blocking receive loop on its own thread.
    pub fn spawn(self, ports: Vec<u16>, store: Store) -> Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new()
            .name("syn-sniffer".into())
            .spawn(move || self.run(&ports, &store))
            .context("spawning sniffer thread")
    }

    fn run(self, ports: &[u16], store: &Store) {
        let mut buf = vec![0u8; BUF_LEN];
        let mut dropped_full = 0u64;
        loop {
            // SAFETY: zeroed sockaddr_ll is valid; recvfrom writes at most `len` bytes.
            let mut from: libc::sockaddr_ll = unsafe { zeroed() };
            let mut from_len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut from as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                tracing::error!(error = %e, "recvfrom failed; sniffer stopping");
                return;
            }
            // Our own outgoing traffic (and loopback's duplicate copy) is irrelevant.
            if from.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            let n = (n as usize).min(buf.len());
            let Some(mut fp) = parse_syn(&buf[..n], ports) else {
                continue;
            };
            fp.captured_at_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            tracing::debug!(
                src = %fp.src, sport = fp.src_port, dport = fp.dst_port, ttl = fp.ttl,
                win = fp.window, mss = ?fp.mss, opts = %fp.options_order, "SYN"
            );
            if !store.insert(fp, Instant::now()) {
                dropped_full += 1;
                if dropped_full.is_power_of_two() {
                    tracing::warn!(dropped_full, "fingerprint store full; dropping SYNs");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_table_parsing() {
        let t =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                 wlp8s0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
                 wlp8s0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n";
        assert_eq!(default_iface_from_route_table(t).as_deref(), Some("wlp8s0"));
        assert_eq!(default_iface_from_route_table("Iface\n"), None);
    }
}
