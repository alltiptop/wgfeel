use super::wire::{Receiver, frames};
use crate::{
    ContextConfig, ContextId, DatagramEvent, Gateway, Limits, PacketBytes, PeerConfig, PeerId,
    forwarding::authorize_routed,
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Instant,
};
use wgfeel_core::{
    Config, Device, DeviceId, Endpoint, GatewayAssignment, GatewayProjection, ManagementConfig,
    Network, NetworkId, NodeId, Policy, TenantKeyAssignment, TenantPrivateKey,
};
use wgfeel_test_support::{fixture_gateway_public, fixture_public};

fn network() -> NetworkId {
    NetworkId::new("family").unwrap()
}
fn id(name: &str) -> DeviceId {
    DeviceId::new(name).unwrap()
}
fn node(name: &str) -> NodeId {
    NodeId::new(name).unwrap()
}
fn device(name: &str) -> PeerId {
    PeerId::Device(id(name))
}
fn entry(name: &str) -> PeerId {
    PeerId::Gateway(node(name))
}
fn context() -> ContextId {
    ContextId::Tenant(network())
}

struct Crypto {
    gateway: Gateway,
    addr: SocketAddr,
}
impl Crypto {
    // Only the owner receives its private key. All peer configurations passed
    // to the packet engine contain public identities.
    fn new(key: u8, peers: Vec<(PeerId, u8)>) -> Self {
        let peers = peers
            .into_iter()
            .map(|(id, public)| PeerConfig {
                id,
                public_key: fixture_public(&[public; 32]),
            })
            .collect();
        let cfg =
            ContextConfig::tenant(network(), TenantPrivateKey::new([key; 32]).unwrap(), peers);
        Self {
            gateway: Gateway::new(vec![cfg], Limits::default()).unwrap(),
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 30100 + u16::from(key))),
        }
    }
    fn receive(&mut self, source: SocketAddr, wire: &PacketBytes) -> Option<DatagramEvent> {
        self.gateway
            .receive_datagram(source, wire.as_bytes())
            .unwrap()
    }
    fn establish(&mut self, peer: &PeerId, other: &mut Crypto) {
        let init = network_output(
            self.gateway
                .initiate_at(&context(), peer, other.addr)
                .unwrap()
                .unwrap(),
        );
        let response = network_output(other.receive(self.addr, &init).unwrap());
        let confirm = network_output(self.receive(other.addr, &response).unwrap());
        assert!(other.receive(self.addr, &confirm).is_none());
    }
    fn encrypt(&mut self, target: &PeerId, bytes: &[u8]) -> PacketBytes {
        network_output(
            self.gateway
                .send_datagram(&context(), target, bytes)
                .unwrap(),
        )
    }
    fn open(&mut self, source: SocketAddr, expected: &PeerId, wire: &PacketBytes) -> PacketBytes {
        let Some(DatagramEvent::Plaintext {
            context: ctx,
            peer,
            packet,
        }) = self.receive(source, wire)
        else {
            panic!("expected authenticated plaintext");
        };
        assert_eq!(ctx, context());
        assert_eq!(peer, *expected);
        packet
    }
}
fn network_output(event: DatagramEvent) -> PacketBytes {
    let DatagramEvent::Network { packet, .. } = event else {
        panic!("expected wire data");
    };
    packet
}

fn projections(ips: [Ipv4Addr; 2]) -> [GatewayProjection; 2] {
    let devices = [("phone", "west", 11), ("laptop", "east", 12)]
        .into_iter()
        .zip(ips)
        .map(|((name, home, key), ip)| {
            Device::new(id(name), fixture_public(&[key; 32]), vec![ip.into()])
                .unwrap()
                .with_gateway(Some(node(home)))
        })
        .collect();
    let net = Network::new(network(), devices)
        .unwrap()
        .with_private_lan(true)
        .with_device_pairs(vec![[id("phone"), id("laptop")]])
        .unwrap();
    let nodes = [("west", 21, 31), ("east", 22, 32)].map(|(name, tenant, service)| {
        let public = fixture_public(&[service; 32]);
        GatewayAssignment::new(
            node(name),
            public.clone(),
            fixture_gateway_public(&public),
            vec![network()],
            vec![TenantKeyAssignment::new(
                network(),
                fixture_public(&[tenant; 32]),
            )],
        )
        .unwrap()
    });
    let config = Config::new(1, vec![net], Policy::new(vec![], vec![], vec![])).unwrap();
    let management = ManagementConfig::new(node("main"), config, nodes.into()).unwrap();
    ["west", "east"].map(|name| management.project_mesh_for(&node(name)).unwrap())
}

#[test]
fn both_entries_observe_the_same_inner_data_ciphertext_after_removing_owned_layers() {
    let [src, dst] = [Ipv4Addr::new(10, 5, 0, 2), Ipv4Addr::new(10, 5, 0, 3)];
    let [west_policy, east_policy] = projections([src, dst]);
    let mut phone = Crypto::new(41, vec![(device("laptop"), 42)]);
    let mut laptop = Crypto::new(42, vec![(device("phone"), 41)]);
    phone.establish(&device("laptop"), &mut laptop);
    let mut phone_outer = Crypto::new(11, vec![(entry("west"), 21)]);
    let mut laptop_outer = Crypto::new(12, vec![(entry("east"), 22)]);
    let mut west = Crypto::new(21, vec![(device("phone"), 11), (entry("east"), 22)]);
    let mut east = Crypto::new(22, vec![(entry("west"), 21), (device("laptop"), 12)]);
    phone_outer.establish(&entry("west"), &mut west);
    west.establish(&entry("east"), &mut east);
    laptop_outer.establish(&entry("east"), &mut east);

    let message = b"known end-to-end application payload";
    let mut ip = vec![0; 28 + message.len()];
    let len = ip.len() as u16;
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[8..10].copy_from_slice(&[64, 17]);
    ip[12..20].copy_from_slice(&[172, 21, 0, 1, 172, 21, 0, 2]);
    ip[20..24].copy_from_slice(&[0x40, 0, 0x40, 1]);
    ip[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    let sum = gotatun::packet::checksum_ipv4_with_skip(&ip[..20]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip[28..].copy_from_slice(message);
    let original = phone.encrypt(&device("laptop"), &ip);
    assert_eq!(original.as_bytes()[..4], [4, 0, 0, 0]);
    let mut delivery = Receiver::default();
    let now = Instant::now();
    let mut arrived = false;
    for carrier in frames(src, dst, 123, original.as_bytes()) {
        let inbound = phone_outer.encrypt(&entry("west"), &carrier);
        let west_clear = west.open(phone_outer.addr, &device("phone"), &inbound);
        assert_eq!(west_clear.as_bytes(), carrier);
        // Reconstruct the native datagram from each entry's decrypted carrier.
        let observe = |packet: &PacketBytes| {
            assert_eq!(
                Receiver::default()
                    .accept(now, src, dst, packet.as_bytes())
                    .as_deref(),
                Some(original.as_bytes())
            );
        };
        observe(&west_clear);
        let (west_label, home, routed) =
            authorize_routed(&west_policy, context(), device("phone"), west_clear).unwrap();
        assert_eq!(home, Some(node("east")));
        assert_eq!(west_label.source, Endpoint::new(network(), id("phone")));
        assert_eq!(
            west_label.destination,
            Endpoint::new(network(), id("laptop"))
        );
        let inter_entry = west.encrypt(&entry("east"), routed.as_bytes());
        let east_clear = east.open(west.addr, &entry("west"), &inter_entry);
        assert_eq!(east_clear.as_bytes(), routed.as_bytes());
        observe(&east_clear);
        let (east_label, home, routed) =
            authorize_routed(&east_policy, context(), entry("west"), east_clear).unwrap();
        assert_eq!(east_label, west_label);
        assert_eq!(home, Some(node("east")));
        let last_hop = east.encrypt(&device("laptop"), routed.as_bytes());
        let local = laptop_outer.open(east.addr, &entry("east"), &last_hop);
        let inner = delivery.accept(now, src, dst, local.as_bytes()).unwrap();
        let received = laptop.open(phone.addr, &device("phone"), &PacketBytes(inner));
        assert_eq!(received.as_bytes(), ip);
        arrived = true;
    }
    assert!(arrived);
}
