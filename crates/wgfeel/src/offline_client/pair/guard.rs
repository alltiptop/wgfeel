//! Host firewall rules for a Linux native peer. The rules outlive its interface.
use super::Peer;
use aws_lc_rs::digest::{SHA256, digest};
use std::{fmt::Write, net::SocketAddr};

pub(super) struct Guard {
    pub table: String,
    pub rules: String,
}

pub(super) fn rules(
    local: &Peer,
    remote: &Peer,
    interface: &str,
    bridge: SocketAddr,
    native: SocketAddr,
) -> Result<Guard, &'static str> {
    if interface.is_empty()
        || interface.len() > 15
        || interface == "lo"
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(
            "use a WireGuard interface name of 1–15 letters, digits, underscores or hyphens",
        );
    }
    let identity = format!(
        "{} {} {interface} {bridge} {native}",
        local.fingerprint()?,
        remote.fingerprint()?
    );
    let id = digest(&SHA256, identity.as_bytes());
    let name = format!(
        "wgfeel_{:032x}",
        u128::from_be_bytes(id.as_ref()[..16].try_into().unwrap())
    );
    let mut rules =
        format!("add table inet {name}\ndelete table inet {name}\nadd table inet {name}\n");
    writeln!(rules, "add set inet {name} active {{ typeof meta iif; }}").unwrap();
    for chain in ["input", "output", "forward"] {
        writeln!(rules, "add chain inet {name} {chain} {{ type filter hook {chain} priority -5; policy accept; }}").unwrap();
    }
    let mut drop = |chain: &str, conditions: String| {
        writeln!(rules, "add rule inet {name} {chain} {conditions} drop").unwrap();
    };
    // A stock WG socket can roam and binds all addresses. Restrict it to the
    // exact local bridge even if an authenticated former peer reaches the host.
    let family = if native.is_ipv4() { "ip" } else { "ip6" };
    let other = if native.is_ipv4() { "ipv6" } else { "ipv4" };
    let port = native.port();
    let peer_port = bridge.port();
    for (chain, selector, port_field, addr_field, peer_field) in [
        ("input", "iifname", "dport", "saddr", "sport"),
        ("output", "oifname", "sport", "daddr", "dport"),
    ] {
        let socket = format!("udp {port_field} {port}");
        drop(chain, format!("{socket} {selector} != \"lo\""));
        drop(chain, format!("{socket} meta nfproto {other}"));
        drop(
            chain,
            format!("{socket} {family} {addr_field} != {}", bridge.ip()),
        );
        drop(chain, format!("{socket} udp {peer_field} != {peer_port}"));
    }
    // An authenticated peer may send any destination IP. Only the confirmed
    // host-to-host traffic is local delivery; this interface is never a router.
    for direction in ["iif", "oif"] {
        drop(
            "forward",
            format!("{direction}name \"{interface}\" meta {direction} @active"),
        );
    }
    for (family, own, peer) in [
        (
            "ip",
            local.ipv4.map(|ip| ip.to_string()),
            remote.ipv4.map(|ip| ip.to_string()),
        ),
        (
            "ip6",
            local.ipv6.map(|ip| ip.to_string()),
            remote.ipv6.map(|ip| ip.to_string()),
        ),
    ] {
        if let (Some(own), Some(peer)) = (own, peer) {
            for (chain, direction, src, dst) in [
                ("input", "iif", &peer, &own),
                ("output", "oif", &own, &peer),
            ] {
                let link = format!("{direction}name \"{interface}\" meta {direction} @active");
                drop(chain, format!("{link} {family} saddr != {src}"));
                drop(chain, format!("{link} {family} daddr != {dst}"));
            }
            for (chain, selector, src, dst) in [
                ("input", "iifname", &peer, &own),
                ("output", "oifname", &own, &peer),
                ("forward", "iifname", &peer, &own),
                ("forward", "oifname", &own, &peer),
            ] {
                let index = if selector == "iifname" { "iif" } else { "oif" };
                drop(
                    chain,
                    format!("{family} saddr {src} meta {index} != @active"),
                );
                drop(
                    chain,
                    format!("{family} daddr {dst} meta {index} != @active"),
                );
                drop(
                    chain,
                    format!("{family} saddr {src} {selector} != \"{interface}\""),
                );
                drop(
                    chain,
                    format!("{family} daddr {dst} {selector} != \"{interface}\""),
                );
            }
        } else {
            let protocol = if family == "ip" { "ipv4" } else { "ipv6" };
            drop(
                "input",
                format!("iifname \"{interface}\" meta iif @active meta nfproto {protocol}"),
            );
            drop(
                "output",
                format!("oifname \"{interface}\" meta oif @active meta nfproto {protocol}"),
            );
        }
    }
    Ok(Guard { table: name, rules })
}
