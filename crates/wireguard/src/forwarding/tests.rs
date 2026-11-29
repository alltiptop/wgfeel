use super::*;
use crate::broadcast;
use wgfeel_core::{
    Config, Device, DeviceId, DevicePublicKey, Network, NetworkId, NodeId, Policy, Rule,
    TenantKeyAssignment,
};
use wgfeel_test_support::{fixture_node_keys, fixture_projection};

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn repair_ipv4(packet: &mut [u8]) {
    packet[10..12].fill(0);
    let value = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&value.to_be_bytes());
}
fn packet(v6: bool, source: &str, destination: &str, protocol: u8, hops: u8) -> Vec<u8> {
    let header = if v6 { 40 } else { 20 };
    let body = if protocol == 6 { 24 } else { 12 };
    let mut bytes = vec![0; header + body];
    if v6 {
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&(body as u16).to_be_bytes());
        bytes[6] = protocol;
        bytes[7] = hops;
        bytes[8..24].copy_from_slice(&source.parse::<Ipv6Addr>().unwrap().octets());
        bytes[24..40].copy_from_slice(&destination.parse::<Ipv6Addr>().unwrap().octets());
    } else {
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&((header + body) as u16).to_be_bytes());
        bytes[6] = 0x40;
        bytes[8] = hops;
        bytes[9] = protocol;
        bytes[12..16].copy_from_slice(&source.parse::<Ipv4Addr>().unwrap().octets());
        bytes[16..20].copy_from_slice(&destination.parse::<Ipv4Addr>().unwrap().octets());
        repair_ipv4(&mut bytes);
    }
    let transport = &mut bytes[header..];
    match protocol {
        6 => {
            transport[0..4].copy_from_slice(&[0x9c, 0x40, 0x1f, 0x90]);
            transport[12] = 0x50;
            transport[13] = 0x10;
        }
        17 => {
            transport[0..4].copy_from_slice(&[0x9c, 0x40, 0x1f, 0x90]);
            transport[4..6].copy_from_slice(&(body as u16).to_be_bytes());
        }
        1 => transport[0] = 8,
        58 => transport[0] = 128,
        _ => {}
    }
    transport[body - 4..].copy_from_slice(b"test");
    let checksum_offset = match protocol {
        6 => Some(16),
        17 => Some(6),
        1 | 58 => Some(2),
        _ => None,
    };
    if let Some(offset) = checksum_offset {
        let mut checked = Vec::new();
        if protocol != 1 {
            if v6 {
                checked.extend_from_slice(&bytes[8..40]);
                checked.extend_from_slice(&(body as u32).to_be_bytes());
                checked.extend_from_slice(&[0, 0, 0, protocol]);
            } else {
                checked.extend_from_slice(&bytes[12..20]);
                checked.extend_from_slice(&[0, protocol]);
                checked.extend_from_slice(&(body as u16).to_be_bytes());
            }
        }
        checked.extend_from_slice(&bytes[header..]);
        let value = checksum(&checked);
        let value = if protocol == 17 && value == 0 {
            0xffff
        } else {
            value
        };
        bytes[header + offset..header + offset + 2].copy_from_slice(&value.to_be_bytes());
    }
    bytes
}
fn udp(v6: bool, source: &str, destination: &str) -> Vec<u8> {
    packet(v6, source, destination, 17, 64)
}

struct Devices {
    network: NetworkId,
    first: DeviceId,
    second: DeviceId,
}
impl Devices {
    fn new() -> Self {
        Self {
            network: NetworkId::new("alpha").unwrap(),
            first: DeviceId::new("first").unwrap(),
            second: DeviceId::new("second").unwrap(),
        }
    }
    fn projection(&self, paired: bool, reverse: bool) -> GatewayProjection {
        let devices = [(&self.first, 1), (&self.second, 2)].map(|(id, host)| {
            Device::new(
                id.clone(),
                DevicePublicKey::new([host; 32]).unwrap(),
                vec![
                    format!("10.1.0.{host}").parse().unwrap(),
                    format!("fd00:1::{host}").parse().unwrap(),
                ],
            )
            .unwrap()
        });
        let mut net = Network::new(self.network.clone(), devices.into()).unwrap();
        if paired {
            net = net
                .with_device_pairs(vec![[self.first.clone(), self.second.clone()]])
                .unwrap();
        }
        let a = Endpoint::new(self.network.clone(), self.first.clone());
        let b = Endpoint::new(self.network.clone(), self.second.clone());
        let mut rules = vec![Rule::new(a.clone(), b.clone(), Action::Allow)];
        if reverse {
            rules.push(Rule::new(b, a, Action::Allow));
        }
        fixture_projection(
            &Config::new(1, vec![net], Policy::new(vec![], rules, vec![])).unwrap(),
            &NodeId::new("entry").unwrap(),
            &fixture_node_keys([9; 32]),
            vec![TenantKeyAssignment::new(
                self.network.clone(),
                DevicePublicKey::new([7; 32]).unwrap(),
            )],
        )
    }
    fn forward(
        &self,
        p: &GatewayProjection,
        from: &DeviceId,
        bytes: Vec<u8>,
    ) -> Result<(Endpoint, PacketBytes), ForwardError> {
        let (traffic, _, bytes) = authorize_routed(
            p,
            ContextId::Tenant(self.network.clone()),
            PeerId::Device(from.clone()),
            PacketBytes(bytes),
        )?;
        Ok((traffic.destination, bytes))
    }
}

#[test]
fn routed_tcp_udp_and_icmp_decrement_one_hop_and_bind_the_source() {
    let d = Devices::new();
    let p = d.projection(false, true);
    for (v6, a, b, protocols) in [
        (false, "10.1.0.1", "10.1.0.2", [6, 17, 1]),
        (true, "fd00:1::1", "fd00:1::2", [6, 17, 58]),
    ] {
        for protocol in protocols {
            let bytes = packet(v6, a, b, protocol, 2);
            let (dest, forwarded) = d.forward(&p, &d.first, bytes).unwrap();
            assert_eq!(dest, Endpoint::new(d.network.clone(), d.second.clone()));
            assert_eq!(forwarded.as_bytes(), packet(v6, a, b, protocol, 1));
        }
        for hops in [0, 1] {
            assert!(matches!(
                d.forward(&p, &d.first, packet(v6, a, b, 17, hops)),
                Err(ForwardError::HopLimitExceeded)
            ));
        }
        for spoof in [b, if v6 { "fd00:2::1" } else { "10.2.0.1" }] {
            assert!(matches!(
                d.forward(&p, &d.first, udp(v6, spoof, b)),
                Err(ForwardError::SourceMismatch)
            ));
        }
    }
}

// One complete v1 carrier, encoded independently from the client implementation.
fn single_pair_carrier(inner: &[u8]) -> Vec<u8> {
    let mut carrier = vec![0; 48 + inner.len()];
    let len = carrier.len() as u16;
    carrier[0] = 0x45;
    carrier[2..4].copy_from_slice(&len.to_be_bytes());
    carrier[6] = 0x40;
    carrier[8..10].copy_from_slice(&[64, 17]);
    carrier[12..20].copy_from_slice(&[10, 1, 0, 1, 10, 1, 0, 2]);
    for port in [20, 22] {
        carrier[port..port + 2].copy_from_slice(&49732u16.to_be_bytes());
    }
    carrier[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    carrier[28..36].copy_from_slice(b"WGFPAIR\x01");
    carrier[44..46].copy_from_slice(&(inner.len() as u16).to_be_bytes());
    carrier[48..].copy_from_slice(inner);
    repair_ipv4(&mut carrier);
    let mut pseudo = carrier[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(len - 20).to_be_bytes());
    pseudo.extend_from_slice(&carrier[20..]);
    let sum = checksum(&pseudo);
    carrier[26..28].copy_from_slice(&(if sum == 0 { u16::MAX } else { sum }).to_be_bytes());
    carrier
}

#[test]
fn reserved_carrier_requires_an_enabled_pair_and_bidirectional_access() {
    use gotatun::{
        noise::{Tunn, index_table::IndexTable, rate_limiter::RateLimiter},
        x25519::{PublicKey, StaticSecret},
    };
    use std::sync::Arc;
    let secret = StaticSecret::from([51; 32]);
    let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&secret), 100));
    let mut inner = Tunn::new(
        secret,
        PublicKey::from(&StaticSecret::from([52; 32])),
        None,
        None,
        IndexTable::from_os_rng(),
        limiter,
    );
    let initiation = inner
        .format_handshake_initiation(false)
        .unwrap()
        .into_bytes();
    let d = Devices::new();
    let carrier = single_pair_carrier(initiation.as_ref());
    for (paired, reverse) in [(false, true), (true, false), (true, true)] {
        let p = d.projection(paired, reverse);
        let result = d.forward(&p, &d.first, carrier.clone());
        if paired && reverse {
            let (dest, forwarded) = result.unwrap();
            assert_eq!(dest, Endpoint::new(d.network.clone(), d.second.clone()));
            assert_eq!(&forwarded.as_bytes()[48..], initiation.as_ref());
            let mut malformed = carrier.clone();
            malformed[35] = 0;
            assert!(matches!(
                d.forward(&p, &d.first, malformed),
                Err(ForwardError::Denied)
            ));
        } else {
            assert!(matches!(result, Err(ForwardError::Denied)));
        }
    }
}

#[test]
fn fragments_options_extensions_and_unrecognized_protocols_fail_closed() {
    let mut unsupported = Vec::new();
    for fragment in [0x8000_u16, 0x2000, 1] {
        let mut bytes = udp(false, "10.1.0.1", "10.1.0.2");
        bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
        repair_ipv4(&mut bytes);
        unsupported.push(bytes);
    }
    let mut options = udp(false, "10.1.0.1", "10.1.0.2");
    options.splice(20..20, [1, 1, 0, 0]);
    options[0] = 0x46;
    let length = options.len() as u16;
    options[2..4].copy_from_slice(&length.to_be_bytes());
    options[10..12].fill(0);
    let check = checksum(&options[..24]);
    options[10..12].copy_from_slice(&check.to_be_bytes());
    unsupported.push(options);
    for protocol in [0, 43, 44, 50, 51, 60, 59, 253, 1] {
        unsupported.push(packet(true, "fd00:1::1", "fd00:1::2", protocol, 64));
    }
    for protocol in [253, 58] {
        unsupported.push(packet(false, "10.1.0.1", "10.1.0.2", protocol, 64));
    }
    for bytes in unsupported {
        assert!(matches!(
            parse(&bytes),
            Err(ForwardError::UnsupportedPacket)
        ));
    }
}

#[test]
fn malformed_transport_lengths_and_ip_lengths_fail_closed() {
    for v6 in [false, true] {
        let (source, destination, header) = if v6 {
            ("fd00:1::1", "fd00:1::2", 40)
        } else {
            ("10.1.0.1", "10.1.0.2", 20)
        };
        for protocol in [6, 17, if v6 { 58 } else { 1 }] {
            let mut short = packet(v6, source, destination, protocol, 64);
            short.truncate(header + if protocol == 6 { 19 } else { 7 });
            let length = short.len();
            if v6 {
                short[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
            } else {
                short[2..4].copy_from_slice(&(length as u16).to_be_bytes());
                repair_ipv4(&mut short);
            }
            assert!(matches!(parse(&short), Err(ForwardError::InvalidPacket)));
        }
        let mut wrong_udp = udp(v6, source, destination);
        wrong_udp[header + 4..header + 6].copy_from_slice(&8_u16.to_be_bytes());
        assert!(matches!(
            parse(&wrong_udp),
            Err(ForwardError::InvalidPacket)
        ));
        for offset in [0x40, 0xf0] {
            let mut wrong_tcp = packet(v6, source, destination, 6, 64);
            wrong_tcp[header + 12] = offset;
            assert!(matches!(
                parse(&wrong_tcp),
                Err(ForwardError::InvalidPacket)
            ));
        }
        let mut wrong_ip = udp(v6, source, destination);
        if v6 {
            wrong_ip[4..6].copy_from_slice(&100_u16.to_be_bytes());
        } else {
            wrong_ip[2..4].copy_from_slice(&100_u16.to_be_bytes());
            repair_ipv4(&mut wrong_ip);
        }
        assert!(matches!(parse(&wrong_ip), Err(ForwardError::InvalidPacket)));
    }
}

#[test]
fn link_local_source_and_destination_are_rejected_in_both_families() {
    for (v6, a, b) in [
        (false, "10.1.0.1", "169.254.0.2"),
        (true, "fd00:1::1", "fe80::2"),
    ] {
        assert!(matches!(
            parse(&udp(v6, a, b)),
            Err(ForwardError::UnsupportedPacket)
        ));
        assert!(matches!(
            parse(&udp(v6, b, a)),
            Err(ForwardError::UnsupportedPacket)
        ));
    }
}

fn broadcast_packet(bytes: Vec<u8>) -> Result<broadcast::Packet, ForwardError> {
    broadcast::Packet::new(PacketBytes(bytes), Ipv4Addr::new(10, 203, 0, 2))
}

#[test]
fn broadcast_scan_honors_source_and_recipient_policy_and_address_families() {
    let lan = NetworkId::new("lan").unwrap();
    let id = |name| DeviceId::new(name).unwrap();
    let endpoint = |name| Endpoint::new(lan.clone(), id(name));
    let devices = [
        ("sender", "10.203.0.2", true),
        ("one", "10.203.0.3", true),
        ("two", "10.203.0.4", true),
        ("denied", "10.203.0.5", true),
        ("silent", "10.203.0.6", false),
        ("custom", "10.4.0.7", true),
        ("ipv6", "fd77:77::8", true),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (name, ip, enabled))| {
        Device::new(
            id(name),
            DevicePublicKey::new([20 + i as u8; 32]).unwrap(),
            vec![ip.parse().unwrap()],
        )
        .unwrap()
        .with_broadcast(enabled.then_some(true))
    })
    .collect();
    let net = Network::new(lan.clone(), devices)
        .unwrap()
        .with_private_lan(true)
        .with_broadcast(false);
    let acl = Policy::new(
        vec![Rule::new(
            endpoint("sender"),
            endpoint("denied"),
            Action::Deny,
        )],
        vec![],
        vec![],
    );
    let entry = NodeId::new("entry").unwrap();
    let p = fixture_projection(
        &Config::new(1, vec![net], acl).unwrap(),
        &entry,
        &fixture_node_keys([9; 32]),
        vec![TenantKeyAssignment::new(
            lan.clone(),
            DevicePublicKey::new([7; 32]).unwrap(),
        )],
    );
    let now = std::time::Instant::now();
    let mut limits = broadcast::Limits::default();
    let mut scan = |sender, source| {
        broadcast::Scan::start(
            &p,
            endpoint(sender),
            &entry,
            PacketBytes(packet(false, source, "10.203.255.255", 17, 1)),
            &mut limits,
            now,
        )
    };
    let (mut valid, _) = scan("sender", "10.203.0.2").unwrap();
    let (targets, last) = valid.next(&p, |_| true, now);
    assert!(last);
    assert_eq!(
        targets
            .into_iter()
            .map(|target| target.peer)
            .collect::<Vec<_>>(),
        [PeerId::Device(id("one")), PeerId::Device(id("two"))]
    );
    for (sender, ip) in [
        ("silent", "10.203.0.6"),
        ("custom", "10.4.0.7"),
        ("sender", "10.203.0.3"),
    ] {
        assert!(scan(sender, ip).is_err());
    }
}

#[test]
fn broadcast_validates_datagram_and_rewrites_each_recipient_independently() {
    let source = "10.203.0.2";
    let dst = "10.203.255.255";
    let request = packet(false, source, dst, 17, 1);
    let accepted = broadcast_packet(request.clone()).unwrap();
    for ip in ["10.203.0.3", "10.203.0.4"] {
        assert_eq!(
            accepted.unicast(ip.parse().unwrap()).as_bytes(),
            packet(false, source, ip, 17, 1)
        );
    }
    for (protocol, ttl) in [(6, 1), (1, 64), (2, 2), (17, 0)] {
        assert!(broadcast_packet(packet(false, source, dst, protocol, ttl)).is_err());
    }
    assert!(broadcast_packet(packet(false, "10.203.0.3", dst, 17, 1)).is_err());
    for (offset, value) in [
        (0, 0x46),
        (6, 0x20),
        (6, 0x80),
        (7, 1),
        (24, 1),
        (22, 0),
        (26, 42),
        (31, 0),
    ] {
        let mut damaged = request.clone();
        damaged[offset] = value;
        if offset == 22 {
            damaged[23] = 0;
        }
        repair_ipv4(&mut damaged);
        assert!(broadcast_packet(damaged).is_err(), "offset {offset}");
    }
}

#[test]
fn broadcast_odd_payload_absent_checksum_zero_source_port_and_computed_zero() {
    let mut bytes = packet(false, "10.203.0.2", "10.203.255.255", 17, 1);
    bytes.push(7);
    bytes[2..4].copy_from_slice(&33u16.to_be_bytes());
    bytes[20..22].fill(0);
    bytes[24..26].copy_from_slice(&13u16.to_be_bytes());
    bytes[26..28].fill(0);
    repair_ipv4(&mut bytes);
    let mut expected = bytes.clone();
    expected[16..20].copy_from_slice(&[10, 203, 0, 3]);
    repair_ipv4(&mut expected);
    let rewritten = broadcast_packet(bytes.clone())
        .unwrap()
        .unicast(Ipv4Addr::new(10, 203, 0, 3));
    assert_eq!(rewritten.as_bytes(), expected);
    // Choose two payload bytes such that the target pseudo-header checksum is zero.
    fn udp_sum(p: &[u8]) -> u16 {
        let mut b = p[12..20].to_vec();
        b.extend_from_slice(&[0, 17, 0, 13]);
        b.extend_from_slice(&p[20..]);
        checksum(&b)
    }
    expected[28..30].fill(0);
    let fix = udp_sum(&expected).to_be_bytes();
    expected[28..30].copy_from_slice(&fix);
    assert_eq!(udp_sum(&expected), 0);
    bytes[28..30].copy_from_slice(&fix);
    let original = udp_sum(&bytes);
    assert_ne!(original, 0);
    bytes[26..28].copy_from_slice(&original.to_be_bytes());
    expected[26..28].fill(255);
    let rewritten = broadcast_packet(bytes)
        .unwrap()
        .unicast(Ipv4Addr::new(10, 203, 0, 3));
    assert_eq!(rewritten.as_bytes(), expected);
}
