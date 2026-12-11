//! Parser tests against hex fixtures in tests/fixtures/.

use probe::parse::{decode_hex, parse_syn};

const PORTS: &[u16] = &[80, 443, 8080];

fn load(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    decode_hex(&text).unwrap_or_else(|| panic!("{path}: bad hex"))
}

#[test]
fn linux_fixture() {
    let f = parse_syn(&load("linux_syn.hex"), PORTS).expect("parse");
    assert_eq!((f.ttl, f.inferred_initial_ttl, f.hops), (52, 64, 12));
    assert_eq!(f.window, 64240);
    assert_eq!(f.mss, Some(1460));
    assert_eq!(f.wscale, Some(7));
    assert_eq!(f.options_order, "M,S,T,N,W");
    assert!(f.timestamps && f.sack_perm && f.df);
}

#[test]
fn loopback_fixture() {
    let f = parse_syn(&load("loopback_syn.hex"), PORTS).expect("parse");
    assert_eq!(f.dst_port, 8080);
    assert_eq!((f.ttl, f.inferred_initial_ttl, f.hops), (64, 64, 0));
    assert_eq!(f.mss, Some(65495));
}

#[test]
fn windows_fixture() {
    let f = parse_syn(&load("windows_syn.hex"), PORTS).expect("parse");
    assert_eq!((f.ttl, f.inferred_initial_ttl, f.hops), (117, 128, 11));
    assert_eq!(f.options_order, "M,N,W,N,N,S");
    assert_eq!(f.wscale, Some(8));
    assert!(!f.timestamps);
}

#[test]
fn macos_fixture() {
    let f = parse_syn(&load("macos_syn.hex"), PORTS).expect("parse");
    assert_eq!(f.inferred_initial_ttl, 64);
    assert_eq!(f.window, 65535);
    assert_eq!(f.options_order, "M,N,W,N,N,T,S,E");
}

#[test]
fn wireguard_fixture() {
    let f = parse_syn(&load("wireguard_syn.hex"), PORTS).expect("parse");
    assert_eq!(f.mss, Some(1380));
}

#[test]
fn ip_options_fixture() {
    let buf = load("ip_options_syn.hex");
    assert_eq!(buf[0] & 0x0F, 6, "fixture must have IHL=6");
    let f = parse_syn(&buf, PORTS).expect("IHL>5 must parse");
    assert_eq!(f.src_port, 52000);
    assert_eq!(f.dst_port, 80);
    assert_eq!(f.ttl, 60);
    assert_eq!(f.mss, Some(1460));
    assert_eq!(f.options_order, "M,S,T,N,W");
}

#[test]
fn fixtures_truncated_never_panic() {
    for name in [
        "linux_syn.hex",
        "loopback_syn.hex",
        "windows_syn.hex",
        "macos_syn.hex",
        "wireguard_syn.hex",
        "ip_options_syn.hex",
    ] {
        let b = load(name);
        for n in 0..b.len() {
            assert!(
                parse_syn(&b[..n], PORTS).is_none(),
                "{name} truncated to {n}"
            );
        }
    }
}

#[test]
fn fixtures_classify_to_their_stack_family() {
    use probe::engine::{stack_family, StackFamily};
    for (name, fam) in [
        ("linux_syn.hex", StackFamily::Linux),
        ("loopback_syn.hex", StackFamily::Linux),
        ("wireguard_syn.hex", StackFamily::Linux),
        ("ip_options_syn.hex", StackFamily::Linux),
        ("windows_syn.hex", StackFamily::Windows),
        ("macos_syn.hex", StackFamily::Apple),
    ] {
        let f = parse_syn(&load(name), PORTS).expect("parse");
        assert_eq!(
            stack_family(&f.options_order),
            fam,
            "{name}: {}",
            f.options_order
        );
    }
}
