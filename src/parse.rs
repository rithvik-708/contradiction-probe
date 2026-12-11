//! Pure IPv4 + TCP SYN parser. No I/O, no panics, no unchecked indexing.
//!
//! Input starts at the IPv4 header (the sniffer uses `SOCK_DGRAM`, so the kernel has
//! already stripped the link-layer header).

use crate::types::TcpFingerprint;
use std::net::Ipv4Addr;

const IPPROTO_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
const IP_DF: u16 = 0x4000;
const FRAG_OFFSET_MASK: u16 = 0x1FFF;
const MIN_HDR: usize = 20;

/// Candidate initial TTLs used by real stacks, ascending.
pub const INITIAL_TTLS: [u8; 4] = [32, 64, 128, 255];

/// Smallest standard initial TTL that is `>= observed`.
pub fn infer_initial_ttl(observed: u8) -> u8 {
    INITIAL_TTLS
        .iter()
        .copied()
        .find(|&t| t >= observed)
        .unwrap_or(255)
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_perm: bool,
    pub timestamps: bool,
    pub order: String,
}

fn kind_label(kind: u8) -> String {
    match kind {
        0 => "E".into(),
        1 => "N".into(),
        2 => "M".into(),
        3 => "W".into(),
        4 => "S".into(),
        5 => "K".into(), // SACK blocks (shouldn't appear in a SYN)
        8 => "T".into(),
        k => format!("?{k}"),
    }
}

/// Walk the TCP options block. Malformed lengths terminate the walk instead of
/// looping or reading out of bounds; whatever was parsed so far is kept.
pub fn parse_tcp_options(opts: &[u8]) -> TcpOptions {
    let mut out = TcpOptions::default();
    let mut order: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(&kind) = opts.get(i) {
        match kind {
            0 => {
                order.push(kind_label(0));
                break;
            }
            1 => {
                order.push(kind_label(1));
                i += 1;
            }
            _ => {
                let Some(&len) = opts.get(i + 1) else { break };
                let len = len as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                let body = &opts[i + 2..i + len];
                order.push(kind_label(kind));
                match (kind, body.len()) {
                    (2, 2) => out.mss = Some(u16::from_be_bytes([body[0], body[1]])),
                    (3, 1) => out.wscale = Some(body[0]),
                    (4, 0) => out.sack_perm = true,
                    (8, _) => out.timestamps = true,
                    _ => {}
                }
                i += len;
            }
        }
    }
    out.order = order.join(",");
    out
}

/// Parse an IPv4 packet; return a fingerprint iff it is an unfragmented TCP segment
/// with SYN set, ACK clear, and a destination port in `our_ports`.
pub fn parse_syn(buf: &[u8], our_ports: &[u16]) -> Option<TcpFingerprint> {
    let first = *buf.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = ((first & 0x0F) as usize) * 4;
    if ihl < MIN_HDR || ihl > buf.len() {
        return None;
    }
    let total_len = be16(buf, 2)? as usize;
    if total_len < ihl {
        return None;
    }
    // Clamp to the IP total length (ignores Ethernet padding) and to what we actually have.
    let pkt = buf.get(..total_len.min(buf.len()))?;

    let frag = be16(pkt, 6)?;
    if frag & FRAG_OFFSET_MASK != 0 {
        return None;
    }
    let df = frag & IP_DF != 0;
    let ip_id = be16(pkt, 4)?;
    let ttl = *pkt.get(8)?;
    if *pkt.get(9)? != IPPROTO_TCP {
        return None;
    }
    let src: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;

    // TCP header starts at IHL, NOT at 20.
    let tcp = pkt.get(ihl..)?;
    if tcp.len() < MIN_HDR {
        return None;
    }
    let src_port = be16(tcp, 0)?;
    let dst_port = be16(tcp, 2)?;
    if !our_ports.contains(&dst_port) {
        return None;
    }
    let data_off = ((*tcp.get(12)? >> 4) as usize) * 4;
    if data_off < MIN_HDR || data_off > tcp.len() {
        return None;
    }
    let flags = *tcp.get(13)?;
    if flags & TCP_SYN == 0 || flags & TCP_ACK != 0 {
        return None;
    }
    let window = be16(tcp, 14)?;
    let opts = parse_tcp_options(tcp.get(MIN_HDR..data_off)?);

    let initial = infer_initial_ttl(ttl);
    Some(TcpFingerprint {
        src: Ipv4Addr::from(src),
        src_port,
        dst_port,
        ttl,
        inferred_initial_ttl: initial,
        hops: initial - ttl,
        window,
        mss: opts.mss,
        wscale: opts.wscale,
        sack_perm: opts.sack_perm,
        timestamps: opts.timestamps,
        options_order: opts.order,
        ip_id,
        df,
        captured_at_unix_ms: 0,
    })
}

/// Decode a hex fixture (whitespace and `#` comments allowed). Test/dev helper.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(clean.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: &[u16] = &[80, 443, 8080];

    /// Build a SYN: `ip_opts` must be a multiple of 4 bytes; `tcp_opts` too.
    fn build(ttl: u8, ip_opts: &[u8], flags: u8, dst_port: u16, tcp_opts: &[u8]) -> Vec<u8> {
        let ihl = 20 + ip_opts.len();
        let doff = 20 + tcp_opts.len();
        let total = ihl + doff;
        let mut p = vec![0u8; total];
        p[0] = 0x40 | (ihl / 4) as u8;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        p[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        p[8] = ttl;
        p[9] = 6;
        p[12..16].copy_from_slice(&[203, 0, 113, 7]);
        p[16..20].copy_from_slice(&[198, 51, 100, 1]);
        p[20..ihl].copy_from_slice(ip_opts);
        let t = &mut p[ihl..];
        t[0..2].copy_from_slice(&51000u16.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[12] = ((doff / 4) as u8) << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t[20..doff].copy_from_slice(tcp_opts);
        p
    }

    // Linux: M,S,T,N,W  (20 bytes)
    const LINUX_OPTS: [u8; 20] = [
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ];

    #[test]
    fn initial_ttl_inference() {
        assert_eq!(infer_initial_ttl(1), 32);
        assert_eq!(infer_initial_ttl(32), 32);
        assert_eq!(infer_initial_ttl(33), 64);
        assert_eq!(infer_initial_ttl(52), 64);
        assert_eq!(infer_initial_ttl(64), 64);
        assert_eq!(infer_initial_ttl(65), 128);
        assert_eq!(infer_initial_ttl(117), 128);
        assert_eq!(infer_initial_ttl(128), 128);
        assert_eq!(infer_initial_ttl(129), 255);
        assert_eq!(infer_initial_ttl(255), 255);
    }

    #[test]
    fn parses_linux_syn() {
        let p = build(52, &[], 0x02, 443, &LINUX_OPTS);
        let f = parse_syn(&p, PORTS).expect("should parse");
        assert_eq!(f.src, Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(f.src_port, 51000);
        assert_eq!(f.dst_port, 443);
        assert_eq!(f.ttl, 52);
        assert_eq!(f.inferred_initial_ttl, 64);
        assert_eq!(f.hops, 12);
        assert_eq!(f.window, 64240);
        assert_eq!(f.mss, Some(1460));
        assert_eq!(f.wscale, Some(7));
        assert!(f.sack_perm && f.timestamps && f.df);
        assert_eq!(f.ip_id, 0x1234);
        assert_eq!(f.options_order, "M,S,T,N,W");
    }

    #[test]
    fn ip_options_shift_tcp_header() {
        // IHL = 6: 4 bytes of IP options (Router Alert). A parser that assumes TCP@20
        // would read the options as ports and reject / mis-parse.
        let p = build(60, &[0x94, 0x04, 0x00, 0x00], 0x02, 80, &LINUX_OPTS);
        assert_eq!(p[0], 0x46);
        let f = parse_syn(&p, PORTS).expect("IHL>5 must parse");
        assert_eq!(f.src_port, 51000);
        assert_eq!(f.dst_port, 80);
        assert_eq!(f.mss, Some(1460));
    }

    #[test]
    fn rejects_syn_ack_and_non_syn() {
        assert!(parse_syn(&build(64, &[], 0x12, 443, &LINUX_OPTS), PORTS).is_none());
        assert!(parse_syn(&build(64, &[], 0x10, 443, &LINUX_OPTS), PORTS).is_none());
        assert!(parse_syn(&build(64, &[], 0x00, 443, &LINUX_OPTS), PORTS).is_none());
    }

    #[test]
    fn rejects_other_ports_protocols_versions_fragments() {
        assert!(parse_syn(&build(64, &[], 0x02, 22, &LINUX_OPTS), PORTS).is_none());
        let mut udp = build(64, &[], 0x02, 443, &LINUX_OPTS);
        udp[9] = 17;
        assert!(parse_syn(&udp, PORTS).is_none());
        let mut v6 = build(64, &[], 0x02, 443, &LINUX_OPTS);
        v6[0] = 0x65;
        assert!(parse_syn(&v6, PORTS).is_none());
        let mut frag = build(64, &[], 0x02, 443, &LINUX_OPTS);
        frag[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
        assert!(parse_syn(&frag, PORTS).is_none());
    }

    #[test]
    fn bad_ihl_and_data_offset() {
        let mut p = build(64, &[], 0x02, 443, &LINUX_OPTS);
        p[0] = 0x44; // IHL 16 bytes < 20
        assert!(parse_syn(&p, PORTS).is_none());
        let mut p = build(64, &[], 0x02, 443, &LINUX_OPTS);
        p[0] = 0x4F; // IHL 60 > TCP fits
        assert!(parse_syn(&p, PORTS).is_none());
        let mut p = build(64, &[], 0x02, 443, &[]);
        p[20 + 12] = 0x40; // doff 16 < 20
        assert!(parse_syn(&p, PORTS).is_none());
        let mut p = build(64, &[], 0x02, 443, &[]);
        p[20 + 12] = 0xF0; // doff 60 > buffer
        assert!(parse_syn(&p, PORTS).is_none());
    }

    #[test]
    fn total_length_clamps_padding_and_truncation() {
        // Trailing Ethernet-style padding beyond total length is ignored.
        let mut p = build(64, &[], 0x02, 443, &LINUX_OPTS);
        p.extend_from_slice(&[0xAA; 6]);
        assert!(parse_syn(&p, PORTS).is_some());
        // Total length shorter than headers → reject.
        let mut p = build(64, &[], 0x02, 443, &LINUX_OPTS);
        p[2..4].copy_from_slice(&30u16.to_be_bytes());
        assert!(parse_syn(&p, PORTS).is_none());
    }

    #[test]
    fn every_truncation_is_safe() {
        let p = build(64, &[0x94, 0x04, 0, 0], 0x02, 443, &LINUX_OPTS);
        for n in 0..p.len() {
            let _ = parse_syn(&p[..n], PORTS);
        }
    }

    #[test]
    fn options_malformed_terminate() {
        // len 0 would loop forever in a naive parser
        let o = parse_tcp_options(&[2, 0, 5, 180]);
        assert_eq!(o.mss, None);
        assert_eq!(o.order, "");
        // len 1 also invalid
        assert_eq!(parse_tcp_options(&[1, 3, 1, 7]).order, "N");
        // overrun: claims 10 bytes, has 4
        let o = parse_tcp_options(&[1, 1, 8, 10, 0, 0]);
        assert_eq!(o.order, "N,N");
        assert!(!o.timestamps);
        // kind with no length byte
        assert_eq!(parse_tcp_options(&[1, 2]).order, "N");
    }

    #[test]
    fn options_eol_and_windows_order() {
        let o = parse_tcp_options(&[2, 4, 5, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2]);
        assert_eq!(o.order, "M,N,W,N,N,S");
        assert_eq!(o.mss, Some(1460));
        assert_eq!(o.wscale, Some(8));
        assert!(o.sack_perm && !o.timestamps);
        let o = parse_tcp_options(&[1, 0, 2, 4, 5, 0xb4]);
        assert_eq!(o.order, "N,E");
        assert_eq!(o.mss, None);
        // wrong-length MSS is recorded in order but not as a value
        let o = parse_tcp_options(&[2, 3, 5]);
        assert_eq!(o.order, "M");
        assert_eq!(o.mss, None);
    }

    #[test]
    fn no_options_means_no_mss() {
        let f = parse_syn(&build(64, &[], 0x02, 443, &[]), PORTS).expect("parse");
        assert_eq!(f.mss, None);
        assert_eq!(f.options_order, "");
    }

    #[test]
    fn hex_decoder() {
        assert_eq!(decode_hex("45 00\n# c\n0a"), Some(vec![0x45, 0, 0x0a]));
        assert_eq!(decode_hex("4"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    mod fuzz {
        use super::super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4000))]
            #[test]
            fn never_panics(buf in proptest::collection::vec(any::<u8>(), 0..200)) {
                let _ = parse_syn(&buf, &[80, 443, 8080]);
            }

            #[test]
            fn never_panics_with_plausible_header(
                ihl in 0u8..16, doff in 0u8..16, flags in any::<u8>(),
                total in any::<u16>(), tail in proptest::collection::vec(any::<u8>(), 0..120)
            ) {
                let mut p = vec![0x40 | ihl, 0];
                p.extend_from_slice(&total.to_be_bytes());
                p.extend_from_slice(&[0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
                p.extend_from_slice(&[0xC7, 0x38, 0x01, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, doff << 4, flags, 0xFF, 0xFF]);
                p.extend_from_slice(&tail);
                let _ = parse_syn(&p, &[443]);
            }

            #[test]
            fn options_never_panic(opts in proptest::collection::vec(any::<u8>(), 0..60)) {
                let _ = parse_tcp_options(&opts);
            }
        }
    }
}
