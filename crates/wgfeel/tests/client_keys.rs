use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "wgfeel-client-keys-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_wgfeel"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn keygen_prints_only_matching_public_key_and_preserves_existing_identity() {
    let dir = Fixture::new();
    let result = dir.run(&["client", "keygen", "--out", "device.key"]);
    assert!(result.status.success(), "keygen failed");
    let path = dir.0.join("device.key");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    let stored = fs::read_to_string(&path).unwrap();
    let raw: [u8; 32] = STANDARD
        .decode(stored.trim_end())
        .unwrap()
        .try_into()
        .unwrap();
    let secret = gotatun::x25519::StaticSecret::from(raw);
    let public = gotatun::x25519::PublicKey::from(&secret);
    assert_eq!(
        result.stdout,
        format!("{}\n", STANDARD.encode(public.as_bytes())).as_bytes()
    );
    assert!(result.stderr.is_empty());
    let duplicate = dir.run(&["client", "keygen", "--out", "device.key"]);
    assert!(!duplicate.status.success());
    assert!(duplicate.stdout.is_empty());
    assert_eq!(fs::read(path).unwrap(), stored.as_bytes());
}

#[test]
fn restrictive_umask_still_leaves_a_readable_owner_only_private_key() {
    let dir = Fixture::new();
    let result = Command::new("sh")
        .current_dir(&dir.0)
        .args([
            "-c",
            "umask 0777\nexec \"$1\" client keygen --out device.key",
            "client-key-test",
            env!("CARGO_BIN_EXE_wgfeel"),
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(
        fs::metadata(dir.0.join("device.key")).unwrap().mode() & 0o7777,
        0o600
    );
}

impl Fixture {
    fn identity(&self, device: &str, last: u8) -> String {
        let outer = self.run(&["client", "keygen", "--out", &format!("{device}.key")]);
        let inner = self.run(&["client", "keygen", "--out", &format!("{device}-inner.key")]);
        assert!(outer.status.success() && inner.status.success());
        let gateway =
            gotatun::x25519::PublicKey::from(&gotatun::x25519::StaticSecret::from([57; 32]));
        let params = serde_json::json!({
            "revision": 2, "user_id": "owner", "network_id": "net", "device_id": device,
            "device_public_key": std::str::from_utf8(&outer.stdout).unwrap().trim_end(),
            "addresses": [format!("10.203.0.{last}")], "mtu": 1280, "dns": [], "split_dns": [],
            "internal_dns": "10.203.0.1", "peers": [{
                "node_id": "home", "public_key": STANDARD.encode(gateway.as_bytes()),
                "endpoints": ["192.0.2.8:51820"], "allowed_ips": ["10.203.0.0/16"]
            }]
        });
        fs::write(self.0.join(format!("{device}.params")), params.to_string()).unwrap();
        let out = self.run(&[
            "client",
            "peer",
            "export",
            "--parameters",
            &format!("{device}.params"),
            "--private-key-file",
            &format!("{device}-inner.key"),
            "--ipv4",
            &format!("172.19.0.{last}"),
            "--ipv6",
            &format!("fd30::{last}"),
            "--out",
            &format!("{device}.public"),
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
    }
}

#[test]
fn independent_confirmation_pins_both_identities_and_cannot_be_overwritten() {
    let dir = Fixture::new();
    dir.identity("phone", 2);
    let laptop = dir.identity("laptop", 3);
    let spare = dir.identity("spare", 4);
    let confirm = |record, fingerprint| {
        dir.run(&[
            "client",
            "peer",
            "confirm",
            "--local",
            "phone.public",
            "--from-file",
            record,
            "--fingerprint",
            fingerprint,
            "--out",
            "laptop.trusted",
        ])
    };
    assert!(!confirm("spare.public", &laptop).status.success());
    assert!(!dir.0.join("laptop.trusted").exists());
    assert!(confirm("laptop.public", &laptop).status.success());
    assert!(!confirm("spare.public", &spare).status.success());
    let build = |local, key| {
        dir.run(&[
            "client",
            "peer",
            "profile",
            "--local",
            local,
            "--peer",
            "laptop.trusted",
            "--private-key-file",
            key,
            "--listen",
            "127.0.0.1:51440",
            "--native-peer",
            "127.0.0.1:51441",
            "--out",
            "pair0.conf",
        ])
    };
    assert!(!build("spare.public", "spare-inner.key").status.success());
    assert!(!build("phone.public", "phone.key").status.success());
    assert!(build("phone.public", "phone-inner.key").status.success());
    let config = fs::read_to_string(dir.0.join("pair0.conf")).unwrap();
    assert!(config.contains("AllowedIPs = 172.19.0.3/32, fd30::3/128\n"));
    assert!(config.contains("Endpoint = 127.0.0.1:51440\n"));
    assert!(config.contains("PreUp = test '%i' = 'pair0'"));
    assert!(!config.contains("0.0.0.0/0"));
    assert!(!config.contains("PostDown"));
}

#[test]
fn altered_record_fields_change_the_fingerprint_and_are_rejected() {
    let dir = Fixture::new();
    dir.identity("phone", 2);
    let genuine = dir.identity("laptop", 3);
    let input: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.0.join("laptop.public")).unwrap()).unwrap();
    for (field, value) in [
        ("network", "another"),
        ("device", "changed"),
        ("ipv4", "172.19.0.5"),
        ("ipv6", "fd30::5"),
        ("transport_ipv4", "10.203.0.5"),
        ("public_key", "invalid"),
    ] {
        let mut altered = input.clone();
        altered[field] = value.into();
        fs::write(dir.0.join("altered.public"), altered.to_string()).unwrap();
        let result = dir.run(&[
            "client",
            "peer",
            "confirm",
            "--local",
            "phone.public",
            "--from-file",
            "altered.public",
            "--fingerprint",
            &genuine,
            "--out",
            "untrusted",
        ]);
        assert!(!result.status.success(), "accepted modified {field}");
        assert!(!dir.0.join("untrusted").exists());
    }
}
