use super::*;
use serde_json::{Value, json};
use wgfeel_management::ProfileParameters;
use wgfeel_store::{CommitStage, GatewayDelivery};
use wgfeel_test_support::{fixture_node_keys, fixture_public};

fn create(service: &mut ManagementService, path: &str, body: Value) -> String {
    let revision = service.identity().unwrap().1;
    let response = authorized(
        service,
        "POST",
        path,
        Some(revision),
        &serde_json::to_vec(&body).unwrap(),
    );
    assert_eq!(response.status, 201);
    serde_json::from_slice::<Value>(&response.body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn provision_owner(service: &mut ManagementService) -> String {
    let child = fixture_node_keys([87; 32]);
    create(
        service,
        "/api/v1/gateways",
        json!({
            "id": "edge", "endpoint": "192.0.2.33:51820",
            "public_key": STANDARD.encode(fixture_public(child.service().expose_bytes()).as_bytes()),
            "gateway_public_key": STANDARD.encode(fixture_public(child.gateway().expose_bytes()).as_bytes())
        }),
    );
    create(service, "/api/v1/users", json!({"name":"New owner"}))
}

fn external_device(service: &mut ManagementService, owner: &str, seed: &[u8; 32]) -> String {
    create(
        service,
        &format!("/api/v1/users/{owner}/devices"),
        json!({
            "name":"Laptop", "gateway":"edge", "public_key":STANDARD.encode(fixture_public(seed).as_bytes())
        }),
    )
}

fn excludes_key(bytes: &[u8], key: &[u8; 32]) {
    for representation in [
        key.to_vec(),
        serde_json::to_vec(key).unwrap(),
        format!("{key:?}").into_bytes(),
        STANDARD.encode(key).into_bytes(),
    ] {
        assert!(
            !bytes
                .windows(representation.len())
                .any(|window| window == representation)
        );
    }
}

#[test]
fn public_handoff_binds_device_key_and_revision_and_keeps_private_bytes_off_nodes_and_disk() {
    let fixture = Fixture::new();
    let mut service = fixture.service();
    let owner = provision_owner(&mut service);
    let mut key = [155; 32]; // Reproducible, WireGuard-clamped device-only secret.
    key[0] &= 248;
    key[31] = (key[31] & 127) | 64;
    let id = external_device(&mut service, &owner, &key);
    let collection = format!("/api/v1/users/{owner}/devices");
    let revision = service.identity().unwrap().1;
    drop(service);
    let mut service = fixture.service();
    let device = format!("{collection}/{id}");
    for removed in [
        format!("{device}/config"),
        format!("{device}/config/{owner}"),
    ] {
        let response = authorized(&mut service, "GET", &removed, None, b"");
        assert_eq!(response.status, 404);
        excludes_key(&response.body, &key);
    }
    let path = format!("{device}/profile-parameters");
    let response = authorized(&mut service, "GET", &path, None, b"");
    assert_eq!(response.status, 200);
    assert_eq!(response.generation, Some(revision));
    let parameters = ProfileParameters::from_json(&response.body).unwrap();
    assert_eq!(parameters.revision(), revision);
    assert_eq!(parameters.user_id().as_str(), owner);
    assert_eq!(parameters.device_id().as_str(), id);
    assert_eq!(parameters.device_public_key(), &fixture_public(&key));
    let mut modified: Value = serde_json::from_slice(&response.body).unwrap();
    for (field, value) in [
        ("/PostUp", json!("hostname")),
        ("/hostname", json!("pc\nPreUp = hostname")),
        ("/peers/0/hostname", json!("edge\nPostDown = hostname")),
        (
            "/peers/0/endpoints",
            json!(["192.0.2.1:5\nPostUp = hostname"]),
        ),
        ("/dns", json!(["/etc/passwd"])),
        (
            "/split_dns",
            json!([{"zone":"example.test","servers":["8.8.8.8"],"Include":"other.conf"}]),
        ),
        ("/mtu", json!(0)),
    ] {
        let mut input = modified.clone();
        if field == "/PostUp" {
            input["PostUp"] = value;
        } else {
            *input.pointer_mut(field).unwrap() = value;
        }
        assert!(ProfileParameters::from_json(&serde_json::to_vec(&input).unwrap()).is_err());
    }
    modified["peers"][0]["PostUp"] = json!("hostname");
    assert!(ProfileParameters::from_json(&serde_json::to_vec(&modified).unwrap()).is_err());

    for read in [
        "/api/v1/config".to_owned(),
        collection,
        device,
        path.clone(),
    ] {
        excludes_key(
            &authorized(&mut service, "GET", &read, None, b"").body,
            &key,
        );
    }
    assert_eq!(
        authorized(
            &mut service,
            "GET",
            &path.replace(&owner, "alice"),
            None,
            b""
        )
        .status,
        404
    );
    let snapshot = service.delivery_snapshot().unwrap();
    excludes_key(format!("{snapshot:?}").as_bytes(), &key);
    excludes_key(&fixture.bytes(), &key);
    let projection = snapshot
        .document()
        .routing()
        .project_mesh_for(&node("edge"))
        .unwrap();
    let delivery = snapshot.delivery(&projection).unwrap();
    excludes_key(&delivery, &key);
    let child = fixture.0.join("child");
    Store::initialize(&child)
        .unwrap()
        .commit_managed_delivery(
            &GatewayDelivery::decode(&delivery).unwrap(),
            &fixture_node_keys([87; 32]),
            &fixture_public(snapshot.node_keys().service().expose_bytes()),
        )
        .unwrap();
    excludes_key(&fs::read(child.join("state.json")).unwrap(), &key);

    drop(service);
    let before = fixture.bytes();
    let mut store = ManagementStore::open(&fixture.path()).unwrap();
    let mut saw_pending = false;
    let outcome = store.rotate_admin_credential_with_checkpoint(&credential(218), |stage| {
        if stage == CommitStage::AfterWrite {
            let pending = fs::read(fixture.path().join(".pending"))?;
            excludes_key(&pending, &key);
            saw_pending = true;
            return Err(std::io::Error::other("test interruption"));
        }
        Ok(())
    });
    assert!(saw_pending && outcome.is_err());
    assert_eq!(fixture.bytes(), before);
    drop(store);
    assert_eq!(
        authorized(&mut fixture.service(), "GET", &path, None, b"").body,
        response.body
    );
}

#[test]
fn external_registrations_reject_low_order_and_reserved_key_aliases_before_commit() {
    let fixture = Fixture::new();
    let mut service = fixture.service();
    let owner = provision_owner(&mut service);
    let key = [99; 32];
    external_device(&mut service, &owner, &key);
    let revision = service.identity().unwrap().1;
    let path = format!("/api/v1/users/{owner}/devices");
    let snapshot = service.delivery_snapshot().unwrap();
    let tenant = snapshot
        .document()
        .routing()
        .assignments()
        .iter()
        .find(|n| n.recipient().as_str() == "edge")
        .unwrap()
        .tenants()
        .iter()
        .find(|t| t.network().as_str() == owner)
        .unwrap();
    let before = fixture.bytes();
    let mut low = [0; 32];
    low[0] = 1;
    for raw in [
        [0; 32],
        low,
        *fixture_public(&key).as_bytes(),
        *tenant.public_key().as_bytes(),
        *fixture_public(node_key().service().expose_bytes()).as_bytes(),
        *fixture_public(node_key().gateway().expose_bytes()).as_bytes(),
    ] {
        let mut alias = raw;
        alias[31] |= 0x80;
        for encoding in [raw, alias] {
            let body = serde_json::to_vec(
                &json!({"name":"Reserved", "public_key":STANDARD.encode(encoding)}),
            )
            .unwrap();
            assert_eq!(
                authorized(&mut service, "POST", &path, Some(revision), &body).status,
                422
            );
        }
    }
    // Registering the device first cannot let a later node take its identity.
    let mut alias = *fixture_public(&key).as_bytes();
    alias[31] |= 0x80;
    let node_request = serde_json::to_vec(&json!({
        "id":"later", "public_key":STANDARD.encode(alias),
        "gateway_public_key":STANDARD.encode([74;32]), "traffic":"off"
    }))
    .unwrap();
    assert_eq!(
        authorized(
            &mut service,
            "POST",
            "/api/v1/gateways",
            Some(revision),
            &node_request
        )
        .status,
        422
    );
    for invalid in [
        json!({"name":"Missing"}),
        json!({"name":"Null","public_key":null}),
        json!({"name":"Private","public_key":STANDARD.encode([88;32]), "private_key":STANDARD.encode(key)}),
    ] {
        let body = serde_json::to_vec(&invalid).unwrap();
        let response = authorized(&mut service, "POST", &path, Some(revision), &body);
        assert_eq!(response.status, 400);
        excludes_key(&response.body, &key);
    }
    assert_eq!(fixture.bytes(), before);
    // A valid alternate encoding is normalized even when it needs modular
    // reduction after clearing the top bit (p + 9 versus the basepoint 9).
    let mut alternative = [0xff; 32];
    alternative[0] = 0xf6;
    let id = create(
        &mut service,
        &path,
        json!({"name":"Equivalent","public_key":STANDARD.encode(alternative)}),
    );
    let response = authorized(
        &mut service,
        "GET",
        &format!("{path}/{id}/profile-parameters"),
        None,
        b"",
    );
    let parameters = ProfileParameters::from_json(&response.body).unwrap();
    let mut canonical = [0; 32];
    canonical[0] = 9;
    assert_eq!(parameters.device_public_key().as_bytes(), &canonical);
}

#[test]
fn enabling_pairs_requires_scoped_capable_nodes_and_external_devices_and_revoke_survives_restart() {
    let f = Fixture::new();
    let mut service = f.service();
    let user = provision_owner(&mut service);
    let first = external_device(&mut service, &user, &[91; 32]);
    let second = external_device(&mut service, &user, &[92; 32]);
    let scoped_relay = create(
        &mut service,
        "/api/v1/gateways",
        json!({
            "id":"relay", "traffic":"relay", "users":[user], "endpoint":"192.0.2.77:51820",
            "public_key": STANDARD.encode([73;32]), "gateway_public_key":STANDARD.encode([74;32])
        }),
    );
    let revision = service.identity().unwrap().1;
    let list = format!("/api/v1/users/{user}/device-pairs");
    let pair = format!("{list}/{first}/{second}");
    let reverse = format!("{list}/{second}/{first}");
    let put = |s: &mut ManagementService, path: &str, rev: u64| {
        authorized(s, "PUT", path, Some(rev), b"{}")
    };

    let unsupported = |r: Response| {
        assert_eq!(r.status, 409);
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
            "device_pair_capability_pending"
        );
    };
    for malformed in [b"[]".as_slice(), br#"{"private_key":"unexpected"}"#] {
        assert_eq!(
            authorized(&mut service, "PUT", &pair, Some(revision), malformed).status,
            400
        );
    }
    unsupported(put(&mut service, &pair, revision));
    let entry_key = fixture_public(&[87; 32]);
    service
        .acknowledge(node("edge"), &entry_key, revision)
        .unwrap(); // old child
    service
        .acknowledge_capabilities(node(&scoped_relay), &key(73), revision, true)
        .unwrap();
    unsupported(put(&mut service, &pair, revision));
    assert!(
        service
            .acknowledge_capabilities(node("edge"), &key(73), revision, true)
            .is_err()
    );
    assert!(
        service
            .acknowledge_capabilities(node("edge"), &entry_key, revision - 1, true)
            .is_err()
    );
    service
        .acknowledge_capabilities(node("edge"), &entry_key, revision, true)
        .unwrap();
    service
        .acknowledge_capabilities(node(&scoped_relay), &key(73), revision, false)
        .unwrap();
    unsupported(put(&mut service, &pair, revision));
    service
        .acknowledge_capabilities(node(&scoped_relay), &key(73), revision, true)
        .unwrap();
    assert_eq!(
        put(&mut service, &pair, revision).generation,
        Some(revision + 1)
    );
    assert_eq!(put(&mut service, &reverse, revision).status, 412);

    drop(service);
    let mut service = f.service();
    let response = authorized(&mut service, "GET", &list, None, b"");
    assert_eq!(response.generation, Some(revision + 1));
    let mut sorted = [&first, &second];
    sorted.sort();
    assert_eq!(
        serde_json::from_slice::<Value>(&response.body).unwrap(),
        json!({"pairs":[sorted]})
    );
    assert_eq!(
        put(&mut service, &reverse, revision + 1).generation,
        Some(revision + 1)
    );
    let wrong_tenant = format!("/api/v1/users/alice/device-pairs/{first}/{second}");
    assert_eq!(put(&mut service, &wrong_tenant, revision + 1).status, 404);
    let suspended = authorized(
        &mut service,
        "POST",
        &format!("/api/v1/users/{user}/suspend"),
        Some(revision + 1),
        b"{}",
    );
    assert_eq!(suspended.generation, Some(revision + 2));
    let revoked = authorized(&mut service, "DELETE", &reverse, Some(revision + 2), b"");
    assert_eq!(revoked.generation, Some(revision + 3));
    let replay = authorized(&mut service, "DELETE", &pair, Some(revision + 3), b"");
    assert_eq!(replay.generation, Some(revision + 3));
    // A new relay expands its scope after revocation. A legacy ACK cannot
    // confirm the durable empty pair policy or release the pending revision.
    create(
        &mut service,
        "/api/v1/gateways",
        json!({
            "id":"later", "traffic":"relay", "users":[user], "endpoint":"192.0.2.88:51820",
            "public_key": STANDARD.encode([81;32]), "gateway_public_key":STANDARD.encode([82;32])
        }),
    );
    let generation = service.identity().unwrap().1;
    assert!(
        service
            .acknowledge(node("later"), &key(81), generation)
            .is_err()
    );
    let distribution = authorized(&mut service, "GET", "/api/v1/distribution", None, b"");
    let distribution: Value = serde_json::from_slice(&distribution.body).unwrap();
    let relay = distribution["gateways"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "later")
        .unwrap();
    assert_eq!(relay["status"], "pending");
    assert_eq!(relay["device_pairs_supported"], false);
    assert_eq!(relay["acknowledged"], Value::Null);
    service
        .acknowledge_capabilities(node("later"), &key(81), generation, true)
        .unwrap();
    let empty = authorized(&mut service, "GET", &list, None, b"");
    assert_eq!(
        serde_json::from_slice::<Value>(&empty.body).unwrap(),
        json!({"pairs":[]})
    );
}

#[test]
fn cross_tenant_reuse_is_external_only_even_when_pairing_a_legacy_registration() {
    let f = Fixture::new();
    let mut service = f.service();
    let alice = provision_owner(&mut service);
    let bob = create(&mut service, "/api/v1/users", json!({"name":"Bob"}));
    let old_private = [61; 32];
    let old_public = *fixture_public(&old_private).as_bytes();
    let mut alias = old_public;
    alias[31] |= 0x80;
    let old_device = external_device(&mut service, &alice, &old_private);
    let first = external_device(&mut service, &bob, &old_private);
    let second = external_device(&mut service, &bob, &[73; 32]);
    drop(service);
    // Version 7 could hold a managed device and an alternate encoding of the
    // same public key in another tenant.
    let mut disk: Value = serde_json::from_slice(&f.bytes()).unwrap();
    disk["management_storage_version"] = json!(7);
    disk.as_object_mut()
        .unwrap()
        .remove("legacy_server_device_keys");
    disk["secrets"]["devices"] = json!([{
        "client":alice,"device":old_device, "private_key":old_private.to_vec()
    }]);
    let network = disk["document"]["config"]["networks"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|n| n["id"] == bob)
        .unwrap();
    let registration = network["devices"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|d| d["id"] == first)
        .unwrap();
    registration["public_key"] = json!(alias.to_vec());
    fs::write(
        f.path().join("state.json"),
        serde_json::to_vec(&disk).unwrap(),
    )
    .unwrap();
    let mut service = f.service();
    let parameters = authorized(
        &mut service,
        "GET",
        &format!("/api/v1/users/{alice}/devices/{old_device}/profile-parameters"),
        None,
        b"",
    );
    assert_eq!(parameters.status, 200);
    let parameters = ProfileParameters::from_json(&parameters.body).unwrap();
    assert_eq!(parameters.device_public_key().as_bytes(), &old_public);
    excludes_key(&f.bytes(), &old_private);
    let third = create(
        &mut service,
        "/api/v1/users",
        json!({"name":"Third tenant"}),
    );
    let rev = service.identity().unwrap().1;
    for public in [old_public, alias] {
        let body =
            serde_json::to_vec(&json!({"name":"Duplicate","public_key":STANDARD.encode(public)}))
                .unwrap();
        let attempted = authorized(
            &mut service,
            "POST",
            &format!("/api/v1/users/{third}/devices"),
            Some(rev),
            &body,
        );
        assert_eq!(attempted.status, 422);
    }
    let r = authorized(
        &mut service,
        "PUT",
        &format!("/api/v1/users/{bob}/device-pairs/{first}/{second}"),
        Some(rev),
        b"{}",
    );
    assert_eq!(r.status, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["error"],
        "device_pair_requires_external_key"
    );

    let invitation = authorized(
        &mut service,
        "POST",
        &format!("/api/v1/users/{third}/device-invitations"),
        Some(rev),
        br#"{"name":"New phone"}"#,
    );
    assert_eq!(invitation.status, 201);
    let token = serde_json::from_slice::<Value>(&invitation.body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let redeem = |service: &mut ManagementService, public| {
        let body = serde_json::to_vec(
            &json!({"device_token": token, "public_key": STANDARD.encode(public)}),
        )
        .unwrap();
        authorized(service, "POST", "/api/v1/device-enrollment", None, &body)
    };
    assert_eq!(redeem(&mut service, alias).status, 422);
    let fresh = fixture_public(&[76; 32]);
    let result = redeem(&mut service, *fresh.as_bytes());
    assert_eq!(result.status, 201);
    assert_eq!(
        ProfileParameters::from_json(&result.body)
            .unwrap()
            .device_public_key(),
        &fresh
    );
    assert_eq!(redeem(&mut service, *fresh.as_bytes()).status, 401);
}
