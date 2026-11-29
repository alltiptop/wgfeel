use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};
use wgfeel_core::*;
use wgfeel_store::*;
use wgfeel_test_support::{fixture_gateway_public, fixture_node_keys, fixture_public};

fn fixture(with_egress: bool) -> (ManagementDocument, ManagementSecrets) {
    let network = NetworkId::new("home").unwrap();
    let node = NodeId::new("node").unwrap();
    let phone = DeviceId::new("phone").unwrap();
    let mut alias = [11; 32];
    alias[31] |= 0x80;
    let config = Config::new(
        1,
        vec![
            Network::new(
                network.clone(),
                vec![
                    Device::new(
                        phone.clone(),
                        DevicePublicKey::new(alias).unwrap(),
                        vec!["10.77.0.2".parse().unwrap()],
                    )
                    .unwrap(),
                ],
            )
            .unwrap()
            .with_private_lan(true),
        ],
        Policy::new(vec![], vec![], vec![]),
    )
    .unwrap();
    let service = DevicePublicKey::new([21; 32]).unwrap();
    let assignment = GatewayAssignment::new(
        node.clone(),
        service.clone(),
        fixture_gateway_public(&service),
        vec![network.clone()],
        vec![TenantKeyAssignment::new(
            network.clone(),
            DevicePublicKey::new([31; 32]).unwrap(),
        )],
    )
    .unwrap();
    let mut routing =
        ManagementConfig::new(NodeId::new("management").unwrap(), config, vec![assignment])
            .unwrap();
    let mut secrets = ManagementSecrets::default();
    secrets
        .insert_tenant(
            node,
            network.clone(),
            TenantPrivateKey::new([131; 32]).unwrap(),
        )
        .unwrap();
    if with_egress {
        let id = EgressId::new("provider").unwrap();
        let peer = fixture_public(&[201; 32]);
        let keys = EgressKeys::new(
            EgressPrivateKey::new([177; 32]).unwrap(),
            Some(PresharedKey::new([178; 32]).unwrap()),
        );
        let profile = EgressProfileFields {
            id: id.clone(),
            name: "Provider".into(),
            node: None,
            pending_node: None,
            secret_revision: 1,
            interface_public_key: keys.interface_public_key(&peer).unwrap(),
            addresses: vec!["fd01::1".parse().unwrap()],
            dns_servers: vec![],
            mtu: None,
            peer_public_key: peer,
            endpoint: "example.test:51820".parse().unwrap(),
            allowed_ips: vec!["::/0".parse().unwrap()],
            persistent_keepalive: None,
            has_preshared_key: true,
        }
        .try_into()
        .unwrap();
        routing = routing
            .with_egress_policy(EgressPolicy {
                profiles: vec![profile],
                ..Default::default()
            })
            .unwrap();
        secrets.insert_egress(id, keys).unwrap();
    }
    let client = Client::new(
        ClientId::new("alice").unwrap(),
        vec![network],
        vec![
            ClientDevice::new(
                phone,
                DeviceMetadata::new(Some("Phone".into()), None).unwrap(),
            ),
            ClientDevice::new(
                DeviceId::new("unassigned").unwrap(),
                DeviceMetadata::new(None, None).unwrap(),
            ),
        ],
    )
    .unwrap();
    (
        ManagementDocument::new(routing, vec![client]).unwrap(),
        secrets,
    )
}

#[test]
fn first_load_discards_legacy_device_scalars_and_preserves_state_and_custody_history() {
    for version in [6, 7] {
        let path = std::env::temp_dir().join(format!(
            "wgfeel-managed-secrets-{}-{version}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = path.join("management");
        let state_path = directory.join("state.json");
        let (document, secrets) = fixture(version == 7);
        let keys = fixture_node_keys([141; 32]);
        let admin = AdminCredential::new([151; 32]).unwrap();
        let mut store = ManagementStore::initialize(&directory).unwrap();
        store
            .commit_with_secrets(&document, &keys, &admin, &secrets, None)
            .unwrap();
        drop(store);
        let fresh: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert!(fresh["secrets"].get("devices").is_none());
        assert_eq!(fresh["legacy_server_device_keys"], json!([]));
        let mut legacy = fresh.clone();
        legacy["management_storage_version"] = json!(version);
        legacy
            .as_object_mut()
            .unwrap()
            .remove("legacy_server_device_keys");
        legacy["secrets"]["devices"] = json!([
            {"client":"alice","device":"phone","private_key":vec![111; 32]},
            {"client":"alice","device":"unassigned","private_key":vec![112; 32]}
        ]);
        if version == 6 {
            legacy["secrets"]
                .as_object_mut()
                .unwrap()
                .remove("egresses");
        }
        let input = serde_json::to_vec(&legacy).unwrap();
        fs::write(&state_path, &input).unwrap();
        // A failed transition must leave the only authoritative snapshot usable on retry.
        let pending = directory.join(".pending");
        symlink(&state_path, &pending).unwrap();
        let store = ManagementStore::open(&directory).unwrap();
        assert!(matches!(store.load(), Err(StoreError::UnsafePath)));
        assert_eq!(fs::read(&state_path).unwrap(), input);
        fs::remove_file(pending).unwrap();
        let state = store.load().unwrap().unwrap();
        assert_eq!(state.document(), &document);
        let mut migrated: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        let mut history = vec![
            [11; 32],
            *fixture_public(&[111; 32]).as_bytes(),
            *fixture_public(&[112; 32]).as_bytes(),
        ];
        history.sort();
        assert_eq!(migrated["legacy_server_device_keys"], json!(history));
        migrated["legacy_server_device_keys"] = json!([]);
        assert_eq!(migrated, fresh);
        let projection = state
            .document()
            .routing()
            .project_mesh_for(&NodeId::new("node").unwrap())
            .unwrap();
        let delivery = state.delivery(&projection).unwrap();
        let decoded = GatewayDelivery::decode(&delivery).unwrap();
        assert_eq!(decoded.projection(), &projection);
        assert_eq!(
            decoded
                .keys()
                .private_key(&NetworkId::new("home").unwrap())
                .unwrap()
                .expose_bytes(),
            &[131; 32]
        );
        assert!(!std::str::from_utf8(&delivery).unwrap().contains("111,111"));

        // Explicitly supplying a replacement document and empty secrets must not erase history.
        drop(store);
        let mut store = ManagementStore::open(&directory).unwrap();
        let empty = ManagementDocument::new(
            ManagementConfig::new(
                NodeId::new("management").unwrap(),
                Config::new(2, vec![], Policy::new(vec![], vec![], vec![])).unwrap(),
                vec![],
            )
            .unwrap(),
            vec![],
        )
        .unwrap();
        store
            .commit_with_secrets(
                &empty,
                &keys,
                &admin,
                &ManagementSecrets::default(),
                Some(1),
            )
            .unwrap();
        drop(store);
        let store = ManagementStore::open(&directory).unwrap();
        let state = store.load().unwrap().unwrap();
        for mut coordinate in history {
            coordinate[31] |= 0x80;
            assert!(state.was_server_device_key(&DevicePublicKey::new(coordinate).unwrap()));
        }
        assert!(!state.was_server_device_key(&fixture_public(&[113; 32])));
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn current_envelope_rejects_device_secrets_and_invalid_legacy_input_is_never_rewritten() {
    let path = std::env::temp_dir().join(format!(
        "wgfeel-rejected-device-secrets-{}",
        std::process::id()
    ));
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let directory = path.join("management");
    let state_path = directory.join("state.json");
    let (document, secrets) = fixture(false);
    let mut store = ManagementStore::initialize(&directory).unwrap();
    store
        .commit_with_secrets(
            &document,
            &fixture_node_keys([141; 32]),
            &AdminCredential::new([151; 32]).unwrap(),
            &secrets,
            None,
        )
        .unwrap();
    let fresh: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    let mut cases = vec![];
    let mut current = fresh.clone();
    current["secrets"]["devices"] = json!([]);
    cases.push(current);
    for history in [
        json!([vec![11; 32], vec![11; 32]]),
        json!([vec![255; 32]]),
        json!(null),
    ] {
        let mut current = fresh.clone();
        current["legacy_server_device_keys"] = history;
        cases.push(current);
    }
    let record = json!({"client":"alice","device":"phone","private_key":vec![111; 32]});
    let mut legacy = fresh;
    legacy["management_storage_version"] = json!(7);
    legacy
        .as_object_mut()
        .unwrap()
        .remove("legacy_server_device_keys");
    for records in [
        json!([{"client":"alice","device":"phone","private_key":vec![111; 31]}]),
        json!([{"client":"alice","device":"phone","private_key":vec![0; 32]}]),
        json!([{"client":"missing","device":"phone","private_key":vec![111; 32]}]),
        json!([record.clone(), record]),
    ] {
        let mut candidate = legacy.clone();
        candidate["secrets"]["devices"] = records;
        cases.push(candidate);
    }
    for case in cases {
        let input = serde_json::to_vec(&case).unwrap();
        fs::write(&state_path, &input).unwrap();
        assert!(matches!(store.load(), Err(StoreError::InvalidState)));
        assert_eq!(fs::read(&state_path).unwrap(), input);
    }
    fs::remove_dir_all(path).unwrap();
}
