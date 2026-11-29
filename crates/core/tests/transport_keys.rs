use wgfeel_core::{
    Config, DevicePublicKey, DomainError, GatewayAssignment, GatewayPrivateKey, ManagementConfig,
    NodeId, NodeKeys, Policy, ServicePrivateKey,
};

fn public(byte: u8) -> DevicePublicKey {
    DevicePublicKey::new([byte; 32]).unwrap()
}
fn node(id: &str, service: u8, gateway: u8) -> GatewayAssignment {
    GatewayAssignment::new(
        NodeId::new(id).unwrap(),
        public(service),
        public(gateway),
        vec![],
        vec![],
    )
    .unwrap()
}

#[test]
fn service_and_gateway_keys_cannot_be_reused_within_or_between_nodes() {
    assert_eq!(
        GatewayAssignment::new(
            NodeId::new("a").unwrap(),
            public(1),
            public(1),
            vec![],
            vec![]
        )
        .unwrap_err(),
        DomainError::DuplicateGatewayKey
    );
    for (service, gateway) in [(1, 3), (3, 1), (2, 3), (3, 2)] {
        let result = ManagementConfig::new(
            NodeId::new("main").unwrap(),
            Config::new(1, vec![], Policy::new(vec![], vec![], vec![])).unwrap(),
            vec![node("a", 1, 2), node("b", service, gateway)],
        );
        assert_eq!(result.unwrap_err(), DomainError::DuplicateGatewayKey);
    }
}

#[test]
fn assignment_decoder_requires_the_independent_gateway_key() {
    let value = serde_json::to_value(node("a", 1, 2)).unwrap();
    for replacement in [
        None,
        Some(serde_json::Value::Null),
        Some(serde_json::json!([1; 32].to_vec())),
    ] {
        let mut invalid = value.clone();
        match replacement {
            None => {
                invalid
                    .as_object_mut()
                    .unwrap()
                    .remove("gateway_public_key");
            }
            Some(key) => invalid["gateway_public_key"] = key,
        }
        assert!(serde_json::from_value::<GatewayAssignment>(invalid).is_err());
    }
    let decoded: GatewayAssignment = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.service_public_key(), &public(1));
    assert_eq!(decoded.gateway_public_key(), &public(2));
}

#[test]
fn permanent_identity_compares_both_secrets_and_redacts_them() {
    let keys = |service, gateway| {
        NodeKeys::new(
            ServicePrivateKey::new([service; 32]).unwrap(),
            GatewayPrivateKey::new([gateway; 32]).unwrap(),
        )
    };
    assert!(keys(1, 1).is_err());
    let original = keys(37, 47).unwrap();
    assert!(original.same_identity(&keys(37, 47).unwrap()));
    assert!(!original.same_identity(&keys(37, 48).unwrap()));
    assert!(!original.same_identity(&keys(38, 47).unwrap()));
    let diagnostic = format!("{original:?}");
    assert!(diagnostic.contains("REDACTED"));
    assert!(!diagnostic.contains("37"));
    assert!(!diagnostic.contains("47"));
}

#[test]
fn x25519_aliases_share_every_role_reservation_but_device_keys_remain_tenant_scoped() {
    use wgfeel_core::{
        Device, DeviceId, GatewayProjection, Network, NetworkId, TenantKeyAssignment,
    };
    let mut nine = [0; 32];
    nine[0] = 9;
    let canonical = DevicePublicKey::new(nine).unwrap();
    let mut alternate = [0xff; 32];
    alternate[0] = 0xf6; // p + 9, with the high bit set.
    let alias = DevicePublicKey::new(alternate).unwrap();
    let registration = |id: &str, key, addr: &str| {
        Device::new(DeviceId::new(id).unwrap(), key, vec![addr.parse().unwrap()]).unwrap()
    };
    let net = |id: &str| NetworkId::new(id).unwrap();
    let first = registration("first", canonical.clone(), "10.9.0.2");
    let second = registration("second", alias.clone(), "10.9.0.3");
    assert_eq!(
        Network::new(net("a"), vec![first.clone(), second.clone()]).unwrap_err(),
        DomainError::DuplicateDeviceKey
    );

    let config = Config::new(
        1,
        vec![
            Network::new(net("a"), vec![first]).unwrap(),
            Network::new(net("b"), vec![second]).unwrap(),
        ],
        Policy::new(vec![], vec![], vec![]),
    )
    .unwrap();
    let entry = |id: &str, service, mesh, tenant| {
        GatewayAssignment::new(
            NodeId::new(id).unwrap(),
            service,
            mesh,
            vec![net("a")],
            vec![TenantKeyAssignment::new(net("a"), tenant)],
        )
    };
    assert_eq!(
        entry("edge", canonical.clone(), alias.clone(), public(13)).unwrap_err(),
        DomainError::DuplicateGatewayKey
    );
    assert_eq!(
        entry("edge", public(11), canonical.clone(), alias.clone()).unwrap_err(),
        DomainError::DuplicateGatewayKey
    );

    let manage = |nodes| ManagementConfig::new(NodeId::new("main").unwrap(), config.clone(), nodes);
    for candidate in [
        entry("edge", alias.clone(), public(12), public(13)),
        entry("edge", public(11), alias.clone(), public(13)),
        entry("edge", public(11), public(12), alias.clone()),
    ] {
        let single_tenant = config
            .with_networks(vec![config.networks()[0].clone()])
            .unwrap();
        assert_eq!(
            ManagementConfig::new(
                NodeId::new("main").unwrap(),
                single_tenant,
                vec![candidate.unwrap()]
            )
            .unwrap_err(),
            DomainError::DuplicateGatewayKey
        );
    }

    let mut legacy = *public(21).as_bytes();
    legacy[31] |= 0x80;
    let other_node = entry(
        "edge",
        public(11),
        public(12),
        DevicePublicKey::new(legacy).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manage(vec![node("remote", 21, 22), other_node]).unwrap_err(),
        DomainError::DuplicateGatewayKey
    );
    let source = manage(vec![
        entry("edge", public(11), public(12), public(13)).unwrap(),
        node("remote", 21, 22),
    ])
    .unwrap();
    assert_eq!(
        source.config().networks()[1].devices()[0].public_key(),
        &alias
    );
    let projected = source
        .project_mesh_for(&NodeId::new("edge").unwrap())
        .unwrap()
        .to_json()
        .unwrap();
    for path in [
        "/assignment/service_public_key",
        "/mesh/1/gateway_public_key",
    ] {
        let mut wire: serde_json::Value = serde_json::from_str(&projected).unwrap();
        *wire.pointer_mut(path).unwrap() = serde_json::json!(alternate.to_vec());
        assert_eq!(
            GatewayProjection::from_json(&wire.to_string()).unwrap_err(),
            DomainError::DuplicateGatewayKey
        );
    }
}
