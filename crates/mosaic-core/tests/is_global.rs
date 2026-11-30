//! Which destinations count as public (exit policy, descriptor hosts). Round 13: IPv6 forms that embed an IPv4
//! address are judged by that address.
#![allow(clippy::unwrap_used)]

use mosaic_core::directory::is_global;
use std::net::IpAddr;

fn g(s: &str) -> bool {
    is_global(&s.parse::<IpAddr>().unwrap())
}

#[test]
fn public_addresses() {
    for a in ["1.1.1.1", "8.8.8.8", "2606:4700::1111", "64:ff9b::808:808", "2002:808:808::1"] {
        assert!(g(a), "{a} is public");
    }
}

#[test]
fn special_purpose_addresses() {
    for a in [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "224.0.0.1",
        "239.255.255.250",
        "192.88.99.1",
        "::1",
        "::",
        "::7f00:1",           // IPv4-compatible 127.0.0.1
        "::ffff:127.0.0.1",   // IPv4-mapped
        "64:ff9b::7f00:1",    // NAT64 → 127.0.0.1
        "64:ff9b::a9fe:a9fe", // NAT64 → 169.254.169.254
        "64:ff9b::a00:1",     // NAT64 → 10.0.0.1
        "64:ff9b:1::a00:1",   // local-use NAT64
        "2002:7f00:1::1",     // 6to4 → 127.0.0.1
        "2002:c0a8:101::1",   // 6to4 → 192.168.1.1
        "2001::1",            // Teredo
        "fec0::1",            // site-local
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "2001:db8::1",
    ] {
        assert!(!g(a), "{a} is not public");
    }
}
