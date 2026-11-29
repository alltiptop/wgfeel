use super::*;
use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use wgfeel_management::ManagementService;

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Installation {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<()>>,
}
impl Installation {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wgfeel-default-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let config = path.join("instance/config");
        fs::create_dir_all(&config).unwrap();
        fs::set_permissions(path.join("instance"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
        // A deliberately unreachable advertised endpoint proves local commands
        // use the installed service without relying on public-IP hairpin routing.
        crate::management::bootstrap::run(&[
            "--traffic".into(),
            "off".into(),
            "--state-dir".into(),
            path.join("instance/state").into_os_string(),
            "--profile".into(),
            config.join("admin.json").into_os_string(),
            "--listen".into(),
            "127.0.0.1:51820".into(),
            "--endpoint".into(),
            "192.0.2.1:51820".into(),
        ])
        .unwrap();
        let mut service = ManagementService::open(&path.join("instance/state")).unwrap();
        let socket = path.join("instance/state/api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown = stop.clone();
        let server = thread::spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("accept: {error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Zeroizing::new(Vec::new());
                loop {
                    let mut chunk = [0; 4096];
                    let count = stream.read(&mut chunk).unwrap();
                    assert!(count > 0);
                    bytes.extend_from_slice(&chunk[..count]);
                    assert!(
                        bytes.len() <= http::MAX_HEADER_BYTES + wgfeel_management::MAX_REQUEST_BODY
                    );
                    if let Some(request) = http::decode_request(&bytes).unwrap() {
                        let response = service.handle_local(request);
                        stream.write_all(&http::encode_response(&response)).unwrap();
                        break;
                    }
                }
            }
        });
        Self {
            path,
            stop,
            server: Some(server),
        }
    }
    fn call(&self, args: &[&str]) -> Result<(), &'static str> {
        run_installed(
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            &self.path,
        )
    }
}

#[test]
fn node_add_without_arguments_prints_one_join_command_without_changing_membership() {
    let install = Installation::new();
    let snapshot = fs::read(install.path.join("instance/state/state.json")).unwrap();
    let output = install.ui(&["node", "add"], "").unwrap();
    assert_eq!(
        output
            .lines()
            .filter(|line| line.starts_with("wgfeel join"))
            .collect::<Vec<_>>(),
        ["wgfeel join --invitation-stdin"]
    );
    let uri = output
        .lines()
        .find(|line| line.starts_with("wgfeel://join/"))
        .unwrap();
    let invitation = wgfeel_protocol::enrollment::Invitation::decode(uri).unwrap();
    assert_eq!(
        invitation.endpoints(),
        &["192.0.2.1:51820".parse().unwrap()]
    );
    assert_eq!(output.matches("wgfeel://join/").count(), 1);
    assert_eq!(
        fs::read(install.path.join("instance/state/state.json")).unwrap(),
        snapshot
    );
}
impl Drop for Installation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let result = self.server.take().unwrap().join();
        let _ = fs::remove_dir_all(&self.path);
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

impl Installation {
    fn ui(&self, args: &[&str], input: &str) -> Result<String, &'static str> {
        let mut out = Vec::new();
        run_with_io(
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            &self.path,
            &mut io::Cursor::new(input),
            &mut out,
            true,
        )?;
        Ok(String::from_utf8(out).unwrap())
    }
    fn users(&self) -> serde_json::Value {
        let response = call(
            &self.path.join("instance/state/api.sock"),
            "",
            "GET",
            "/api/v1/users",
            None,
            b"",
        )
        .unwrap();
        assert_eq!(response.status, 200);
        serde_json::from_slice(&response.body).unwrap()
    }
    fn register_laptop(&self, user: &str) {
        self.ui(
            &["device", "add", "--user", user, "--name", "laptop"],
            &STANDARD.encode([59; 32]),
        )
        .unwrap();
    }
    fn redeem(&self, admin: &str, screen: &str, public: u8) -> Response {
        let token = screen
            .lines()
            .find(|s| wgfeel_management::is_device_invitation_format(s))
            .unwrap();
        let body = serde_json::to_vec(
            &serde_json::json!({"device_token":token,"public_key":STANDARD.encode([public;32])}),
        )
        .unwrap();
        call(
            &self.path.join("instance/state/api.sock"),
            &format!("Bearer {admin}"),
            "POST",
            "/api/v1/device-enrollment",
            None,
            &body,
        )
        .unwrap()
    }
    fn gateway(&self) {
        let body = serde_json::json!({
            "id": "edge", "public_key": STANDARD.encode([51; 32]),
            "gateway_public_key": STANDARD.encode([52; 32]), "endpoint": "192.0.2.2:51821"
        });
        let response = call(
            &self.path.join("instance/state/api.sock"),
            "",
            "POST",
            "/api/v1/gateways",
            call(
                &self.path.join("instance/state/api.sock"),
                "",
                "GET",
                "/api/v1/users",
                None,
                b"",
            )
            .unwrap()
            .generation,
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        assert!((200..300).contains(&response.status));
    }
}
fn uuid(value: &str) {
    assert_eq!(value.len(), 36);
    assert_eq!(value.as_bytes()[14], b'4');
    assert!(b"89ab".contains(&value.as_bytes()[19]));
}
#[test]
fn user_add_without_a_gateway_reports_an_id_and_creates_no_devices() {
    let install = Installation::new();
    let out = install.ui(&["user", "add", "Alice"], "").unwrap();
    let users = install.users();
    let owner = &users["users"][0];
    let id = owner["id"].as_str().unwrap();
    uuid(id);
    assert_eq!(out, format!("User added: Alice ({id})\n"));
    assert_eq!(owner["devices"], serde_json::json!([]));
}

#[test]
fn device_add_selects_an_owner_offers_a_default_name_and_registers_the_pasted_key() {
    let install = Installation::new();
    install.gateway();
    for who in ["Alice", "Bob"] {
        install.ui(&["user", "add", who], "").unwrap();
    }
    let initial = install.users();
    let owner = initial["users"][1]["id"].as_str().unwrap();
    install.register_laptop(owner);
    let before = install.users();
    for input in ["0\n", "\n"] {
        let screen = install.ui(&["device", "add"], input).unwrap();
        assert!(screen.contains("Select user") && screen.contains("0. cancel"));
        assert_eq!(install.users(), before);
    }
    assert!(
        install
            .ui(&["device", "add"], "2\n\ninvalid-key\n")
            .is_err()
    );
    assert_eq!(install.users(), before);
    let key = STANDARD.encode([58; 32]);
    let screen = install
        .ui(&["device", "add"], &format!("2\n\n{key}\n"))
        .unwrap();
    assert!(screen.contains("Select user [0]:") && screen.contains("Enter device name [device2]:"));
    assert!(screen.contains("Enter public key:") && screen.contains("Device added: device2"));
    assert!(!screen.contains("wgfd_"));
    let data = install.users();
    assert_eq!(data["users"][0]["devices"], before["users"][0]["devices"]);
    let device = data["users"][1]["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["metadata"]["name"] == "device2")
        .unwrap();
    uuid(device["id"].as_str().unwrap());
    assert!(device["registration"].is_object());
    assert!(!device["addresses"].as_array().unwrap().is_empty());

    let snapshot = install.users();
    let screen = install
        .ui(&["device", "add", "--get-token"], "2\n")
        .unwrap();
    assert!(
        screen
            .lines()
            .last()
            .is_some_and(wgfeel_management::is_device_invitation_format)
    );
    assert!(!screen.contains("Enter device name") && !screen.contains("Enter public key"));
    assert_eq!(install.users(), snapshot);
}

#[test]
fn first_and_later_device_invitations_only_register_on_redemption() {
    let install = Installation::new();
    install.ui(&["user", "add", "Alice"], "").unwrap();
    let initial = install.users();
    let id = initial["users"][0]["id"].as_str().unwrap();
    let first = install
        .ui(
            &[
                "device",
                "add",
                "--get-token",
                "--user",
                id,
                "--name",
                "phone",
            ],
            "",
        )
        .unwrap();
    let second = install
        .ui(&["device", "add", "--get-token", "--name", "laptop"], "1\n")
        .unwrap();
    assert_eq!(initial, install.users());
    let admin = install.ui(&["token", "rotate"], "").unwrap();
    let missing_entry = install.redeem(admin.trim(), &first, 53);
    assert_eq!(missing_entry.status, 409);
    assert_eq!(initial, install.users());
    install.gateway();
    assert_eq!(install.redeem(admin.trim(), &first, 53).status, 201);
    assert_eq!(install.redeem(admin.trim(), &first, 54).status, 401);
    assert_eq!(install.redeem(admin.trim(), &second, 54).status, 201);
    let data = install.users();
    let devices = data["users"][0]["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|d| d["registration"].is_object()));
}

#[test]
fn installed_menus_generate_ids_save_public_parameters_and_confirm_every_deletion() {
    let installation = Installation::new();
    installation.gateway();
    let profile = fs::read(installation.path.join("instance/config/admin.json")).unwrap();
    let added = installation.ui(&["user", "add", "Alice"], "").unwrap();
    assert!(added.contains("User added: Alice"));
    installation.register_laptop(installation.users()["users"][0]["id"].as_str().unwrap());
    let users = installation.users();
    let id = users["users"][0]["id"].as_str().unwrap();
    let device = users["users"][0]["devices"][0]["id"].as_str().unwrap();
    uuid(id);
    uuid(device);
    assert_ne!(id, device);
    assert_eq!(users["users"][0]["name"], "Alice");
    let saved = installation.path.join("laptop.params");
    let screen = installation
        .ui(
            &["user", "list"],
            &format!("1\n4\n1\n3\n{}\n0\n0\n0\n", saved.display()),
        )
        .unwrap();
    assert!(screen.contains("1. Alice, 1 devices"));
    assert!(screen.contains("1. laptop (10.203.0.2, fd77:77::2)\n"));
    assert!(!screen.contains(&format!("1. laptop ({device})")));
    assert!(screen.contains("Profile parameters saved."));
    assert!(!screen.contains("PrivateKey"));
    let params: serde_json::Value = serde_json::from_slice(&fs::read(saved).unwrap()).unwrap();
    assert_eq!(params["device_id"], device);
    assert_eq!(params["device_public_key"], STANDARD.encode([59; 32]));
    assert_eq!(
        params["addresses"],
        serde_json::json!(["10.203.0.2", "fd77:77::2"])
    );
    assert_eq!(params["peers"][0]["endpoints"][0], "192.0.2.2:51821");
    assert!(
        installation
            .ui(&["device", "show", device], "")
            .unwrap()
            .contains("laptop:")
    );
    let state = installation.path.join("instance/state/state.json");
    let before = fs::read(&state).unwrap();
    for input in ["", "\n", "n\n", "yes\n", "Y\n"] {
        let screen = installation
            .ui(&["device", "delete", device], input)
            .unwrap();
        assert!(screen.contains(&format!(
            "Delete device laptop ({device}) from user Alice ({id})? (y/n) [n]:"
        )));
        assert!(screen.contains("Cancelled."));
        assert!(fs::read(&state).unwrap() == before);
    }
    installation
        .ui(&["user", "remove", "--id", id], "\n")
        .unwrap();
    installation.ui(&["node", "delete", "edge"], "n\n").unwrap();
    assert!(fs::read(&state).unwrap() == before);
    assert!(installation.ui(&["user", "add", "Alice"], "").is_err());
    assert_eq!(fs::read(&state).unwrap(), before);
    installation.ui(&["device", "delete"], "1\n1\ny\n").unwrap();
    assert_eq!(
        installation.users()["users"][0]["devices"],
        serde_json::json!([])
    );
    let phone = STANDARD.encode([55; 32]);
    let added = installation
        .ui(&["user", "show", id], &format!("1\nphone\n{phone}\n0\n"))
        .unwrap();
    assert!(added.contains("Device added: phone"));
    let second = installation.users()["users"][0]["devices"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(second, device);
    uuid(&second);
    installation.ui(&["user", "remove"], "1\ny\n").unwrap();
    assert_eq!(installation.users()["users"], serde_json::json!([]));
    installation.ui(&["node", "delete", "edge"], "y\n").unwrap();
    assert_eq!(
        fs::read(installation.path.join("instance/config/admin.json")).unwrap(),
        profile
    );
}
#[test]
fn suspend_resume_and_token_rotation_preserve_devices_names_and_keys() {
    let installation = Installation::new();
    installation.gateway();
    installation.ui(&["user"], "1\nAlice\n0\n").unwrap();
    installation.register_laptop(installation.users()["users"][0]["id"].as_str().unwrap());
    let users = installation.users();
    let id = users["users"][0]["id"].as_str().unwrap();
    let path = installation.path.join("instance/state/state.json");
    installation.ui(&["user", "show", id], "3\n0\n").unwrap();
    assert_eq!(installation.users()["users"][0]["suspended"], true);
    installation.ui(&["user", "show", id], "3\n0\n").unwrap();
    assert_eq!(installation.users(), users);
    let before: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let first = installation.ui(&["token", "rotate"], "").unwrap();
    let second = installation.ui(&["token", "rotate"], "").unwrap();
    assert_ne!(first, second);
    assert_eq!(STANDARD.decode(first.trim()).unwrap().len(), 32);
    let mut after: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_ne!(before["admin_verifier"], after["admin_verifier"]);
    after["admin_verifier"] = before["admin_verifier"].clone();
    assert_eq!(after, before);
}
#[test]
fn invalid_commands_and_eof_cannot_mutate_state() {
    let installation = Installation::new();
    let path = installation.path.join("instance/state/state.json");
    let before = fs::read(&path).unwrap();
    for args in [
        vec!["user", "list", "--unknown", "value"],
        vec!["user", "add", "Alice", "unexpected"],
        vec!["device", "add", "--name", "a", "--name", "b"],
        vec!["node", "add", "--unknown", "value"],
        vec!["token", "unknown"],
        vec!["user", "remove", "alice"],
    ] {
        assert!(installation.ui(&args, "y\n").is_err());
    }
    for args in [
        vec!["user"],
        vec!["user", "add"],
        vec!["device", "delete"],
        vec!["user", "show"],
    ] {
        installation.ui(&args, "").unwrap();
    }
    assert_eq!(fs::read(path).unwrap(), before);
}
#[test]
fn connection_options_and_private_socket_boundaries_remain_enforced() {
    let installation = Installation::new();
    for args in [
        vec!["user", "list", "--socket", "/missing"],
        vec!["user", "list", "--credential-file", "/missing"],
        vec![
            "user",
            "list",
            "--profile",
            "/missing",
            "--socket",
            "/missing",
        ],
    ] {
        assert_eq!(
            installation.call(&args),
            Err("choose --profile or both --socket and --credential-file")
        );
    }
    assert!(
        installation
            .call(&["user", "list", "--profile", "/missing"])
            .is_err()
    );
    let socket = installation.path.join("instance/state/api.sock");
    let state = installation.path.join("instance/state/state.json");
    let before = fs::read(&state).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(installation.ui(&["user", "list"], "").is_err());
    fs::remove_file(socket).unwrap();
    assert!(installation.ui(&["user", "list"], "").is_err());
    assert_eq!(fs::read(state).unwrap(), before);
}

#[test]
fn installed_egress_commands_roundtrip_real_placement_and_grants() {
    let install = Installation::new();
    install.gateway();
    install.ui(&["user", "add", "Alice"], "").unwrap();
    let users = install.users();
    let alice = users["users"][0]["id"].as_str().unwrap();
    let source = format!(
        "[Interface]\nAddress = 172.16.0.42/24\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = VPN.Example.net.:51820\n",
        STANDARD.encode([41; 32]),
        STANDARD.encode([42; 32])
    );
    let receipt = install
        .ui(
            &[
                "egress",
                "add",
                "--config-stdin",
                "--node",
                "edge",
                "--users",
                alice,
                "--routes",
                "10.40.0.0/16",
            ],
            &source,
        )
        .unwrap();
    assert!(receipt.contains("rebuild and re-import"));
    let users = install.users();
    let id = users["users"][0]["egresses"][0]["egress_id"]
        .as_str()
        .unwrap();
    assert_eq!(
        users["users"][0]["egresses"][0]["routes"],
        serde_json::json!(["10.40.0.0/16"])
    );
    let list = install.ui(&["user", "egress", "list", alice], "").unwrap();
    assert!(
        list.contains("vpn.example.net") && list.contains("10.40.0.0/16") && list.contains("edge")
    );
    install
        .ui(
            &[
                "user",
                "egress",
                "set",
                alice,
                id,
                "--internet",
                "--non-interactive",
            ],
            "",
        )
        .unwrap();
    let user_menu = install.ui(&["user", "show", alice], "0\n").unwrap();
    assert!(user_menu.contains("5. egresses") && user_menu.contains("0.0.0.0/0"));
    let before = install.users();
    install
        .ui(&["user", "egress", "remove", alice, id], "\n")
        .unwrap();
    assert_eq!(install.users(), before);
    install
        .ui(&["user", "egress", "remove", alice, id], "y\n")
        .unwrap();
    assert_eq!(
        install.users()["users"][0]["egresses"],
        serde_json::json!([])
    );
}

#[test]
fn broadcast_commands_and_menus_share_stored_and_inherited_settings() {
    let installation = Installation::new();
    installation.gateway();
    let screen = installation
        .ui(&["user", "add", "Alice", "--broadcast", "off"], "")
        .unwrap();
    assert!(screen.contains("User added: Alice"));
    let owner = installation.users();
    assert_eq!(owner["users"][0]["broadcast"], false);
    installation.register_laptop(owner["users"][0]["id"].as_str().unwrap());
    let data = installation.users();
    let user = data["users"][0]["id"].as_str().unwrap();
    let first = data["users"][0]["devices"][0]["id"].as_str().unwrap();
    assert!(
        installation
            .ui(&["device", "broadcast", "show", first], "")
            .unwrap()
            .contains("inherit (currently off)")
    );
    assert!(
        installation
            .ui(&["user", "broadcast", "set", user, "on"], "")
            .unwrap()
            .contains("Broadcast: on")
    );
    let screen = installation
        .ui(&["device", "broadcast", "set", first, "inherit"], "")
        .unwrap();
    assert!(screen.contains("inherit (currently on)") && !screen.contains("PrivateKey"));
    let screen = installation
        .ui(
            &[
                "device",
                "add",
                "--get-token",
                "--user",
                user,
                "--name",
                "phone",
                "--broadcast",
                "off",
            ],
            "2\n2\n2\n0\n",
        )
        .unwrap();
    let admin = installation.ui(&["token", "rotate"], "").unwrap();
    let response = installation.redeem(admin.trim(), &screen, 57);
    assert_eq!(response.status, 201);
    let device: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    let phone = device["device_id"].as_str().unwrap();
    let card = installation
        .ui(&["device", "broadcast", "show", phone], "")
        .unwrap();
    assert!(card.contains("Broadcast: off"));
    let screen = installation.ui(&["user", "show", user], "6\n0\n").unwrap();
    assert!(screen.contains("6. broadcast") && screen.contains("Broadcast: off"));
    assert!(
        installation
            .ui(&["user", "broadcast", "set", user, "inherit"], "")
            .is_err()
    );
}
