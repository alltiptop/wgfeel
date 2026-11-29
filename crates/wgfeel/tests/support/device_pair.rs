use super::*;
use serde_json::json;
use std::{net::Ipv6Addr, path::PathBuf};

// Both bridge processes see only their own outer device key. The stock-format
// inner profiles run in independent native WireGuard protocol peers.
struct DeviceFiles {
    id: String,
    directory: PathBuf,
    fingerprint: String,
    native: UdpSocket,
    bridge: UdpSocket,
}

impl DeviceFiles {
    fn register(
        fixture: &Fixture,
        user: &str,
        name: &str,
        home: &str,
        protected: [&str; 2],
    ) -> Self {
        let directory = fixture.0.join(name);
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let outer = directory.join("outer.key");
        let inner = directory.join("inner.key");
        let parameters = directory.join("params");
        let public = offline(&["client", "keygen", "--out", path(&outer)]);
        offline(&["client", "keygen", "--out", path(&inner)]);
        let created = api::json(
            &fixture.state(),
            "POST",
            &format!("/api/v1/users/{user}/devices"),
            json!({"name":name, "gateway":home, "public_key":public}),
        );
        let id = created["id"].as_str().unwrap().to_owned();
        let response = api::get(
            &fixture.state(),
            &format!("/api/v1/users/{user}/devices/{id}/profile-parameters"),
        );
        assert_eq!(response.status, 200);
        fs::write(&parameters, &response.body).unwrap();
        let fingerprint = offline(&[
            "client",
            "peer",
            "export",
            "--parameters",
            path(&parameters),
            "--private-key-file",
            path(&inner),
            "--ipv4",
            protected[0],
            "--ipv6",
            protected[1],
            "--out",
            path(&directory.join("identity")),
        ]);
        Self {
            id,
            directory,
            fingerprint,
            native: UdpSocket::bind("127.0.0.1:0").unwrap(),
            bridge: UdpSocket::bind("127.0.0.1:0").unwrap(),
        }
    }

    fn prepare(&self, remote: &Self) -> (Vec<OsString>, Client) {
        let own = self.directory.join("identity");
        let pin = self.directory.join("trusted");
        let profile = self.directory.join("pair.conf");
        let endpoint = self.bridge.local_addr().unwrap().to_string();
        let native = self.native.local_addr().unwrap().to_string();
        offline(&[
            "client",
            "peer",
            "confirm",
            "--local",
            path(&own),
            "--from-file",
            path(&remote.directory.join("identity")),
            "--fingerprint",
            &remote.fingerprint,
            "--out",
            path(&pin),
        ]);
        offline(&[
            "client",
            "peer",
            "profile",
            "--local",
            path(&own),
            "--peer",
            path(&pin),
            "--listen",
            &endpoint,
            "--native-peer",
            &native,
            "--private-key-file",
            path(&self.directory.join("inner.key")),
            "--out",
            path(&profile),
        ]);
        let mut client = Client::from_config(&fs::read(profile).unwrap());
        client.socket = self.native.try_clone().unwrap();
        client.socket.set_nonblocking(true).unwrap();
        let args = [
            "client",
            "bridge",
            "--local",
            path(&own),
            "--peer",
            path(&pin),
            "--listen",
            &endpoint,
            "--native-peer",
            &native,
            "--parameters",
            path(&self.directory.join("params")),
            "--private-key-file",
            path(&self.directory.join("outer.key")),
        ]
        .map(OsString::from)
        .to_vec();
        (args, client)
    }

    fn ordinary_client(&self, f: &Fixture, user: &str, revision: u64) -> Client {
        let response = api::get(
            &f.state(),
            &format!(
                "/api/v1/users/{user}/devices/{}/profile-parameters",
                self.id
            ),
        );
        assert_eq!(
            (response.status, response.generation),
            (200, Some(revision))
        );
        let params = self.directory.join("params");
        fs::write(&params, &response.body).unwrap();
        let profile = self.directory.join("ordinary.conf");
        offline(&[
            "client",
            "profile",
            "build",
            "--parameters",
            path(&params),
            "--private-key-file",
            path(&self.directory.join("outer.key")),
            "--out",
            path(&profile),
        ]);
        Client::from_config(&fs::read(profile).unwrap())
    }
}

fn restart_child(
    f: &Fixture,
    id: &str,
    listen: SocketAddr,
    generation: Option<u64>,
) -> ManagedChild {
    let mut child = spawn(vec![
        "serve".into(),
        "--control".into(),
        "child".into(),
        "--state-dir".into(),
        f.0.join(id).into(),
        "--listen".into(),
        listen.to_string().into(),
    ]);
    let ready: Value = serde_json::from_slice(&child.next_stdout_line(WAIT).unwrap()).unwrap();
    assert_eq!(ready["node_id"], id);
    if let Some(generation) = generation {
        assert_eq!(ready["generation"], generation);
    }
    child
}

fn establish_pair(clients: &mut [Client; 2], initiators: &[usize]) {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        for &initiator in initiators {
            let client = &mut clients[initiator];
            if let Some(first) = client.tunnel.format_handshake_initiation(false) {
                client
                    .socket
                    .send_to(first.into_bytes().as_ref(), client.endpoint)
                    .unwrap();
            }
        }
        for client in &mut *clients {
            client.poll();
            if let Some(timer) = client.tunnel.update_timers().unwrap() {
                let wire: Packet = timer.into();
                client
                    .socket
                    .send_to(wire.as_ref(), client.endpoint)
                    .unwrap();
            }
        }
        if clients.iter_mut().all(|c| {
            c.tunnel
                .encapsulate_with_session(Packet::copy_from(&[]))
                .is_ok()
        }) {
            return;
        }
        assert!(Instant::now() < until, "native end-to-end handshake failed");
        thread::sleep(Duration::from_millis(20));
    }
}

// A new responder index in authenticated data proves that rotation completed;
// another transfer on the pre-existing session would not establish this.
fn rekey(clients: &mut [Client; 2]) {
    fn receiver(client: &mut Client) -> u32 {
        let packet = client
            .tunnel
            .encapsulate_with_session(Packet::copy_from(&[]))
            .unwrap()
            .into_bytes();
        u32::from_le_bytes(packet.as_ref()[4..8].try_into().unwrap())
    }
    let previous = receiver(&mut clients[0]);
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut retry = Instant::now();
    loop {
        if Instant::now() >= retry {
            // Announce both outer addresses using authenticated WireGuard data.
            clients[1].send(&[]);
            let packet = clients[0].tunnel.format_handshake_initiation(true).unwrap();
            clients[0]
                .socket
                .send_to(packet.into_bytes().as_ref(), clients[0].endpoint)
                .unwrap();
            retry = Instant::now() + Duration::from_secs(1);
        }
        for client in &mut *clients {
            client.poll();
        }
        if receiver(&mut clients[0]) != previous {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "inner session did not rekey through the new NAT mappings"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn rejects_corrupt_inner_data(clients: &mut [Client; 2]) {
    clients[1].poll();
    let clear = packet(clients[0].address, clients[1].address, 167);
    let mut wire = clients[0]
        .tunnel
        .encapsulate_with_session(Packet::copy_from(&clear))
        .unwrap()
        .into_bytes()
        .as_ref()
        .to_vec();
    *wire.last_mut().unwrap() ^= 1;
    clients[0]
        .socket
        .send_to(&wire, clients[0].endpoint)
        .unwrap();
    let deadline = Instant::now() + Duration::from_millis(350);
    while Instant::now() < deadline {
        assert!(
            clients[1].poll().is_empty(),
            "corrupted inner datagram produced plaintext"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn ipv6_full_mtu(clients: &mut [Client; 2], source: usize) {
    let addresses = ["fd92::2", "fd92::1"].map(|ip| ip.parse::<Ipv6Addr>().unwrap());
    let destination = 1 - source;
    let mut ip = vec![0x5a; 1280];
    ip[..48].fill(0);
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&1240u16.to_be_bytes());
    ip[6] = 17;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&addresses[source].octets());
    ip[24..40].copy_from_slice(&addresses[destination].octets());
    ip[40..44].copy_from_slice(&[0x12, 0x34, 0x12, 0x35]);
    ip[44..46].copy_from_slice(&1240u16.to_be_bytes());
    let mut pseudo = ip[8..40].to_vec();
    pseudo.extend_from_slice(&1240u32.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&ip[40..]);
    ip[46..48].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    let until = Instant::now() + WAIT;
    loop {
        clients[source].send(&ip);
        let attempt = Instant::now() + Duration::from_millis(200);
        while Instant::now() < attempt {
            if clients[destination]
                .poll()
                .iter()
                .any(|received| received == &ip)
            {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(
            Instant::now() < until,
            "full-MTU protected IPv6 datagram did not arrive"
        );
    }
}

// Two in-memory TCP stacks exchange ordinary HTTP on the protected addresses.
// Every IP packet goes through the generated inner WireGuard profiles.
fn http_echo(clients: &mut [Client; 2]) {
    use wgfeel_protocol::{Request, Response, http, tcp};
    let marker = b"a message private to the two device owners";
    let request = http::encode_request(Request {
        method: "POST",
        target: "/echo",
        authorization: None,
        if_match: None,
        body: marker,
    })
    .unwrap();
    let mut client_buffers = tcp::Buffers::new(1).unwrap();
    let mut server_buffers = tcp::Buffers::new(tcp::SERVER_SOCKETS).unwrap();
    let mut source = tcp::Client::new(&mut client_buffers, 313, request).unwrap();
    let mut target = tcp::Server::new(&mut server_buffers, 317).unwrap();
    let start = Instant::now();
    let mut echoed = false;
    loop {
        for packet in clients[0].poll() {
            if packet.get(9) == Some(&6) {
                source.receive(&packet).unwrap();
            }
        }
        for packet in clients[1].poll() {
            if packet.get(9) == Some(&6) {
                target.receive(&packet).unwrap();
            }
        }
        source.poll(start.elapsed()).unwrap();
        while let Some(ip) = source.take_packet() {
            clients[0].send(&ip);
        }
        target
            .poll_with(start.elapsed(), |r| {
                assert_eq!(r.method, "POST");
                assert_eq!(r.target, "/echo");
                assert_eq!(r.body, marker);
                echoed = true;
                Response {
                    status: 200,
                    generation: None,
                    body: r.body.to_vec(),
                }
            })
            .unwrap();
        while let Some(ip) = target.take_packet() {
            clients[1].send(&ip);
        }
        if let Some(response) = source.take_response() {
            let response = response.unwrap();
            assert!(echoed && response.status == 200 && response.body == marker);
            return;
        }
        assert!(
            start.elapsed() < WAIT,
            "protected HTTP round trip timed out"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

fn denied(clients: &mut [Client; 2], marker: u8) {
    let bytes = packet(clients[0].address, clients[1].address, marker);
    let until = Instant::now() + Duration::from_millis(700);
    while Instant::now() < until {
        clients[0].send(&bytes);
        assert!(
            !clients[1].poll().iter().any(|p| p == &bytes),
            "revoked data reached peer"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn native_pair_from_exported_local_profiles_crosses_entries_and_relay_and_obeys_applied_revocation()
{
    let f = Fixture::new();
    f.initialize();
    let mut main = f.start(1);
    let (one, one_addr) = f.start_child("one");
    let (relay, relay_addr) = f.start_child("two");
    let (three, three_addr) = f.start_child("three");
    let (links, advertised) = Links::start(vec![one_addr, relay_addr, three_addr]);
    for ((id, mode), endpoint) in [("one", "entry"), ("two", "relay"), ("three", "entry")]
        .into_iter()
        .zip(advertised)
    {
        f.join_child_mode(id, endpoint, Some(mode));
    }
    // Keep the relay one revision behind to exercise the live capability gate.
    stop(relay);
    let user = api::json(&f.state(), "POST", "/api/v1/users", json!({"name":"Alice"}));
    let user = user["id"].as_str().unwrap();
    let phone = DeviceFiles::register(&f, user, "phone", "one", ["10.253.0.2", "fd92::2"]);
    let laptop = DeviceFiles::register(&f, user, "laptop", "three", ["10.253.0.1", "fd92::1"]);
    let other = api::json(&f.state(), "POST", "/api/v1/users", json!({"name":"Bob"}));
    let other_user = other["id"].as_str().unwrap();
    let other_device = api::json(
        &f.state(),
        "POST",
        &format!("/api/v1/users/{other_user}/devices"),
        json!({"name":"Phone", "gateway":"one", "public_key": STANDARD.encode(wgfeel_test_support::fixture_public(&[77;32]).as_bytes())}),
    );
    let foreign = other_device["id"].as_str().unwrap();
    let cross = format!("/api/v1/users/{user}/device-pairs/{}/{foreign}", laptop.id);
    assert_eq!(
        api::request(&f.state(), "PUT", &cross, &json!({})).status,
        404
    );
    let path = format!(
        "/api/v1/users/{user}/device-pairs/{}/{}",
        phone.id, laptop.id
    );
    let phone_path = format!("/api/v1/users/{user}/devices/{}", phone.id);
    let unsupported = api::request(&f.state(), "PUT", &path, &json!({}));
    assert_eq!(unsupported.status, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&unsupported.body).unwrap()["error"],
        "device_pair_capability_pending"
    );
    let mut nodes = vec![one, restart_child(&f, "two", relay_addr, None), three];
    let base = api::get(&f.state(), "/api/v1/users").generation.unwrap();
    stop(main);
    main = f.start(base);
    applied(&f, base, &mut nodes);
    {
        let mut ordinary = [
            phone.ordinary_client(&f, user, base),
            laptop.ordinary_client(&f, user, base),
        ];
        for client in &mut ordinary {
            client.establish();
        }
        exchange(&mut ordinary, 0, 1, 154);
    }
    let enabled = api::json(&f.state(), "PUT", &path, json!({}));
    assert_eq!(enabled["generation"], base + 1);
    applied(&f, base + 1, &mut nodes);
    let [(args_a, a), (args_b, b)] = [phone.prepare(&laptop), laptop.prepare(&phone)];
    let profiles = [phone, laptop].map(|input| input.directory.join("pair.conf"));
    stop(main);
    for node in nodes.drain(..) {
        stop(node);
    }
    links.connect_only(&[(0, 1), (1, 2)]);
    for (id, address) in [
        ("one", one_addr),
        ("two", relay_addr),
        ("three", three_addr),
    ] {
        nodes.push(restart_child(&f, id, address, Some(base + 1)));
    }
    let start_bridges = || [spawn(args_a.clone()), spawn(args_b.clone())];
    let mut bridges = start_bridges();
    let mut clients = [a, b];
    establish_pair(&mut clients, &[0]);
    exchange_with_limits(&mut clients, 0, 1, 155, 0, WAIT);
    exchange_with_limits(&mut clients, 1, 0, 156, 0, WAIT);

    links.rebind_external();
    rekey(&mut clients);
    rejects_corrupt_inner_data(&mut clients);
    for source in [0, 1] {
        ipv6_full_mtu(&mut clients, source);
    }
    http_echo(&mut clients);
    for (initiators, source, marker) in [(&[1][..], 1, 162), (&[0, 1][..], 0, 163)] {
        for bridge in bridges {
            bridge.terminate().unwrap();
        }
        for (client, profile) in clients.iter_mut().zip(&profiles) {
            let mut fresh = Client::from_config(&fs::read(profile).unwrap());
            fresh.socket = client.socket.try_clone().unwrap();
            *client = fresh;
        }
        bridges = start_bridges();
        establish_pair(&mut clients, initiators);
        exchange_with_limits(&mut clients, source, 1 - source, marker, 0, WAIT);
    }
    links.connect_only(&[(0, 1), (0, 2), (1, 2)]);
    main = f.start(base + 1);
    api::json(
        &f.state(),
        "POST",
        &format!("/api/v1/users/{user}/suspend"),
        json!({}),
    );
    applied(&f, base + 2, &mut nodes);
    denied(&mut clients, 158);
    api::json(&f.state(), "DELETE", &path, Value::Null);
    applied(&f, base + 3, &mut nodes);
    api::json(
        &f.state(),
        "POST",
        &format!("/api/v1/users/{user}/resume"),
        json!({}),
    );
    applied(&f, base + 4, &mut nodes);
    denied(&mut clients, 159);
    stop(main);
    stop(nodes.remove(0));
    nodes.push(restart_child(&f, "one", one_addr, Some(base + 4)));
    for bridge in bridges {
        bridge.terminate().unwrap();
    }
    bridges = start_bridges();
    denied(&mut clients, 161);
    main = f.start(base + 4);
    applied(&f, base + 4, &mut nodes);
    api::json(&f.state(), "PUT", &path, json!({}));
    applied(&f, base + 5, &mut nodes);
    exchange_with_limits(&mut clients, 1, 0, 160, 0, WAIT);
    api::json(&f.state(), "DELETE", &phone_path, Value::Null);
    applied(&f, base + 6, &mut nodes);
    denied(&mut clients, 164);
    let remaining = api::json(
        &f.state(),
        "GET",
        &format!("/api/v1/users/{user}/device-pairs"),
        Value::Null,
    );
    assert_eq!(remaining["pairs"], json!([]));
    stop(main);
    // Each device can revoke trust even while main is offline. One deletes
    // its pin; the other receives a valid pin bound to the wrong identity.
    let [phone_pin, laptop_pin] = profiles.map(|path| path.with_file_name("trusted"));
    fs::copy(&phone_pin, &laptop_pin).unwrap();
    fs::remove_file(phone_pin).unwrap();
    for bridge in bridges {
        let exit = bridge.wait(Duration::from_secs(5)).unwrap();
        assert!(
            exit.status.success(),
            "bridge failed during local revocation"
        );
    }
    for node in nodes {
        stop(node);
    }
}
