use super::{ContextConfig, ContextId, WireGuardError, local_contexts};
use wgfeel_core::{
    Config, Device, DeviceId, DevicePublicKey, GatewayAssignment, GatewayProjection,
    ManagementConfig, Network, NetworkId, NodeId, NodeKeys, Policy, TenantKeyAssignment,
    TenantPrivateKey,
};

fn node(value: &str) -> NodeId {
    NodeId::new(value).unwrap()
}
fn network(value: &str) -> NetworkId {
    NetworkId::new(value).unwrap()
}
fn seed(number: u8) -> [u8; 32] {
    let mut bytes = [61; 32];
    bytes[9] = number;
    bytes
}
fn public(number: u8) -> DevicePublicKey {
    wgfeel_test_support::fixture_public(&seed(number))
}
fn projection(recipient: &str, provisioned: bool) -> GatewayProjection {
    let device = Device::new(
        DeviceId::new("client").unwrap(),
        public(5),
        vec!["10.1.0.1".parse().unwrap()],
    )
    .unwrap();
    let config = Config::new(
        17,
        vec![
            Network::new(network("alpha"), vec![device]).unwrap(),
            Network::new(network("beta"), vec![]).unwrap(),
        ],
        Policy::new(vec![], vec![], vec![]),
    )
    .unwrap();
    let first = GatewayAssignment::new(
        node("gateway-a"),
        public(1),
        wgfeel_test_support::fixture_gateway_public(&public(1)),
        vec![network("alpha"), network("beta")],
        if provisioned {
            vec![TenantKeyAssignment::new(network("alpha"), public(2))]
        } else {
            vec![]
        },
    )
    .unwrap();
    let second = GatewayAssignment::new(
        node("gateway-b"),
        public(3),
        wgfeel_test_support::fixture_gateway_public(&public(3)),
        vec![network("alpha")],
        vec![TenantKeyAssignment::new(network("alpha"), public(4))],
    )
    .unwrap();
    ManagementConfig::new(node("management"), config, vec![first, second])
        .unwrap()
        .project_for(&node(recipient))
        .unwrap()
}
fn contexts(
    projection: &GatewayProjection,
    keys: &NodeKeys,
    tenants: &[(NetworkId, TenantPrivateKey)],
) -> Result<Vec<ContextConfig>, WireGuardError> {
    local_contexts(
        projection,
        &node("management"),
        &node("gateway-a"),
        keys,
        tenants.iter().map(|(network, key)| (network, key)),
    )
}

#[test]
fn local_material_uses_derived_key_identity_and_excludes_unassigned_networks() {
    let accepted = projection("gateway-a", true);
    let node_key = wgfeel_test_support::fixture_node_keys(seed(1));
    let mut equivalent = seed(2);
    equivalent[0] ^= 1;
    let local = [(network("alpha"), TenantPrivateKey::new(equivalent).unwrap())];
    let configs = contexts(&accepted, &node_key, &local).unwrap();
    assert_eq!(configs.len(), 3);
    let tenant = configs
        .iter()
        .find(|config| config.id == ContextId::Tenant(network("alpha")))
        .unwrap();
    let client = crate::PeerConfig {
        id: crate::PeerId::Device(DeviceId::new("client").unwrap()),
        public_key: public(5),
    };
    assert!(tenant.peers.contains(&client));
    let keys = super::validate_context_configs(&configs, super::Limits::default()).unwrap();
    for (config, key) in configs.iter().zip(keys) {
        let expected = match &config.id {
            ContextId::Service => public(1),
            ContextId::Gateway => wgfeel_test_support::fixture_gateway_public(&public(1)),
            ContextId::Tenant(id) if *id == network("alpha") => public(2),
            context => panic!("unexpected local key for {context:?}"),
        };
        assert_eq!(key, expected);
    }
    assert!(matches!(
        contexts(&projection("gateway-b", true), &node_key, &local),
        Err(WireGuardError::InvalidConfiguration)
    ));
    let encoded = accepted.to_json().unwrap();
    let debug = format!("{accepted:?} {configs:?}");
    for secret in [seed(1), seed(2), equivalent, seed(3), seed(4), seed(5)] {
        assert!(!encoded.contains(&format!("{secret:?}").replace(' ', "")));
        assert!(!debug.contains(&format!("{secret:?}")));
    }
    assert!(!encoded.contains("private_key"));
    assert!(!encoded.contains("gateway-b"));
}

#[test]
fn transit_only_projection_produces_no_tenant_keys_or_service_peers() {
    let configs = contexts(
        &projection("gateway-a", false),
        &wgfeel_test_support::fixture_node_keys(seed(1)),
        &[],
    )
    .unwrap();
    assert_eq!(configs.len(), 2);
    assert!(configs.iter().any(|c| c.id == ContextId::Gateway));
    let service = configs.iter().find(|c| c.id == ContextId::Service).unwrap();
    assert!(service.peers.is_empty());
    assert_eq!(
        wgfeel_test_support::fixture_public(service.private_key.expose_bytes()),
        public(1)
    );
}
