use base64::{Engine, engine::general_purpose::STANDARD};
use std::{fs, os::unix::fs::PermissionsExt};
use wgfeel_core::*;
use wgfeel_management::{ManagementService, ProfileParameters, Request, Response};
use wgfeel_store::ManagementStore;
fn get(service: &mut ManagementService, path: &str) -> Response {
    service.handle_local(Request {
        method: "GET",
        target: path,
        authorization: None,
        if_match: None,
        body: b"",
    })
}
fn change(
    service: &mut ManagementService,
    revision: &mut u64,
    method: &str,
    path: &str,
    body: serde_json::Value,
) -> String {
    let body = if method == "DELETE" {
        Vec::new()
    } else {
        serde_json::to_vec(&body).unwrap()
    };
    let response = service.handle_local(Request {
        method,
        target: path,
        authorization: None,
        if_match: Some(&format!("\"{revision}\"")),
        body: &body,
    });
    assert!(
        (200..300).contains(&response.status),
        "HTTP {}",
        response.status
    );
    *revision += 1;
    assert_eq!(response.generation, Some(*revision));
    serde_json::from_slice::<serde_json::Value>(&response.body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}
#[test]
fn private_lan_provisioning_preserves_public_parameters_and_scopes_tenant_keys_to_nodes() {
    let root = std::env::temp_dir().join(format!("wgfeel-provisioning-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let dual = GatewayAssignment::new(
        NodeId::new("edge-3").unwrap(),
        DevicePublicKey::new([33; 32]).unwrap(),
        DevicePublicKey::new([133; 32]).unwrap(),
        vec![],
        vec![],
    )
    .unwrap()
    .with_hostname(Some("oslo.example".into()))
    .unwrap()
    .with_endpoints(vec![
        "[2001:db8::3]:51820".parse().unwrap(),
        "192.0.2.3:51820".parse().unwrap(),
        "[2001:db8::4]:51821".parse().unwrap(),
    ])
    .unwrap()
    .with_auto_networks(true);
    let document = ManagementDocument::new(
        ManagementConfig::new(
            NodeId::new("management").unwrap(),
            Config::new(1, vec![], Policy::new(vec![], vec![], vec![])).unwrap(),
            vec![dual],
        )
        .unwrap(),
        vec![],
    )
    .unwrap();
    let mut store = ManagementStore::initialize(&root.join("state")).unwrap();
    store
        .commit(
            &document,
            &wgfeel_test_support::fixture_node_keys([197; 32]),
            &AdminCredential::new([211; 32]).unwrap(),
            None,
        )
        .unwrap();
    drop(store);
    let mut service = ManagementService::open(&root.join("state")).unwrap();
    let mut revision = 1;
    for (id, key, endpoint) in [
        ("one", 31, "192.0.2.1:51820"),
        ("two", 32, "192.0.2.2:51820"),
    ] {
        change(
            &mut service,
            &mut revision,
            "POST",
            "/api/v1/gateways",
            serde_json::json!({"id":id,"public_key":STANDARD.encode([key;32]),"gateway_public_key":STANDARD.encode([key+40;32]),"endpoint":endpoint}),
        );
    }
    let alice = change(
        &mut service,
        &mut revision,
        "POST",
        "/api/v1/users",
        serde_json::json!({"name":"Alice"}),
    );
    let bob = change(
        &mut service,
        &mut revision,
        "POST",
        "/api/v1/users",
        serde_json::json!({"name":"Bob"}),
    );
    let mut devices = Vec::new();
    for (user, name, gateway, addresses, seed) in [
        (&alice, "phone", "one", vec![], 181),
        (&alice, "laptop", "two", vec![], 182),
        (&bob, "phone", "two", vec![], 183),
        (&alice, "custom", "edge-3", vec!["10.77.0.4"], 184),
    ] {
        devices.push(change(
            &mut service,
            &mut revision,
            "POST",
            &format!("/api/v1/users/{user}/devices"),
            serde_json::json!({"name":name,"gateway":gateway,"addresses":addresses,"public_key":STANDARD.encode(wgfeel_test_support::fixture_public(&[seed;32]).as_bytes())}),
        ));
    }
    let unique: std::collections::BTreeSet<_> = devices.iter().chain([&alice, &bob]).collect();
    assert_eq!(unique.len(), 6);
    let profile_path = |index: usize| {
        format!(
            "/api/v1/users/{alice}/devices/{}/profile-parameters",
            devices[index]
        )
    };
    let parameters = |service: &mut ManagementService, index| {
        let response = get(service, &profile_path(index));
        assert_eq!(response.status, 200);
        ProfileParameters::from_json(&response.body).unwrap()
    };
    let first = parameters(&mut service, 0);
    let profile = first.fields();
    assert_eq!(
        profile.device_public_key,
        wgfeel_test_support::fixture_public(&[181; 32])
    );
    assert_eq!(profile.user_id.as_str(), alice);
    assert_eq!(profile.device_id.as_str(), devices[0]);
    assert_eq!(profile.hostname.as_deref(), Some("phone"));
    assert_eq!(profile.internal_dns.to_string(), "10.203.0.1");
    assert!(profile.dns.is_empty());
    assert_eq!(profile.peers.len(), 3);
    assert_eq!(profile.peers[0].node_id.as_str(), "one");
    assert_eq!(profile.peers[0].endpoints[0].to_string(), "192.0.2.1:51820");
    assert_eq!(
        profile.peers[0]
            .allowed_ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.203.0.0/16", "fd77:77::/64", "10.77.0.4/32"]
    );
    for (index, addresses) in [
        (0, vec!["10.203.0.2", "fd77:77::2"]),
        (1, vec!["10.203.0.3", "fd77:77::3"]),
        (3, vec!["10.77.0.4"]),
    ] {
        let profile = parameters(&mut service, index);
        assert_eq!(
            profile
                .addresses()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            addresses
        );
    }
    let custom = parameters(&mut service, 3);
    let peers = &custom.fields().peers;
    assert_eq!(peers[0].node_id.as_str(), "edge-3");
    assert_eq!(peers[0].hostname.as_deref(), Some("oslo.example"));
    assert_eq!(
        peers[0]
            .endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "[2001:db8::3]:51820",
            "192.0.2.3:51820",
            "[2001:db8::4]:51821"
        ]
    );
    assert!(!peers[0].allowed_ips.is_empty());
    assert!(peers[1..].iter().all(|p| p.allowed_ips.is_empty()));
    let a = Endpoint::new(
        NetworkId::new(&alice).unwrap(),
        DeviceId::new(&devices[0]).unwrap(),
    );
    let laptop = Endpoint::new(
        NetworkId::new(&alice).unwrap(),
        DeviceId::new(&devices[1]).unwrap(),
    );
    let b = Endpoint::new(
        NetworkId::new(&bob).unwrap(),
        DeviceId::new(&devices[2]).unwrap(),
    );
    let snapshot = service.delivery_snapshot().unwrap();
    let routing = snapshot.document().routing();
    for gateway in routing.assignments() {
        let projection = snapshot
            .document()
            .project_for(gateway.recipient())
            .unwrap();
        let restored = GatewayProjection::from_json(&projection.to_json().unwrap()).unwrap();
        for network in restored.config().networks() {
            for device in network.devices() {
                assert!(device.hostname().is_some());
            }
        }
    }
    assert_eq!(routing.config().decision(&a, &laptop), Action::Allow);
    assert_eq!(routing.config().decision(&a, &b), Action::Deny);
    for node in routing.assignments() {
        assert_eq!(node.tenants().len(), 2);
        let peer = profile
            .peers
            .iter()
            .find(|p| &p.node_id == node.recipient())
            .unwrap();
        assert_eq!(peer.endpoints, node.endpoints());
        assert_eq!(peer.hostname.as_deref(), node.hostname());
        assert_eq!(
            peer.allowed_ips.is_empty(),
            node.recipient().as_str() != "one"
        );
        for tenant in node.tenants() {
            assert_eq!(
                &peer.public_key == tenant.public_key(),
                tenant.network().as_str() == alice
            );
        }
        let delivery = snapshot
            .delivery(&routing.project_mesh_for(node.recipient()).unwrap())
            .unwrap();
        assert!(
            !std::str::from_utf8(&delivery)
                .unwrap()
                .contains(&serde_json::to_string(&[181; 32]).unwrap())
        );
    }
    drop(snapshot);
    change(
        &mut service,
        &mut revision,
        "POST",
        &format!("/api/v1/users/{alice}/suspend"),
        serde_json::json!({}),
    );
    drop(service);
    let mut service = ManagementService::open(&root.join("state")).unwrap();
    let snapshot = service.delivery_snapshot().unwrap();
    let routing = snapshot.document().routing();
    assert_eq!(routing.config().decision(&a, &laptop), Action::Deny);
    assert_eq!(routing.config().decision(&laptop, &a), Action::Deny);
    for node in routing.assignments() {
        let projected = routing.project_mesh_for(node.recipient()).unwrap();
        assert_eq!(projected.config().decision(&a, &laptop), Action::Deny);
    }
    let persisted = parameters(&mut service, 0);
    assert_eq!(persisted.revision(), revision);
    let mut expected = serde_json::to_value(&first).unwrap();
    expected["revision"] = revision.into();
    assert_eq!(serde_json::to_value(&persisted).unwrap(), expected);
    drop(snapshot);
    change(
        &mut service,
        &mut revision,
        "POST",
        &format!("/api/v1/users/{alice}/resume"),
        serde_json::json!({}),
    );
    assert_eq!(
        service
            .delivery_snapshot()
            .unwrap()
            .document()
            .routing()
            .config()
            .decision(&a, &laptop),
        Action::Allow
    );
    change(
        &mut service,
        &mut revision,
        "DELETE",
        &format!("/api/v1/users/{alice}/devices/{}", devices[0]),
        serde_json::Value::Null,
    );
    assert_eq!(get(&mut service, &profile_path(0)).status, 404);
    drop(service);
    fs::remove_dir_all(root).unwrap();
}
