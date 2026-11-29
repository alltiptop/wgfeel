//! Opt-in Linux kernel test for the native peer firewall, using two disposable
//! network namespaces. Requires iproute2, nftables, ping, a reviewed wg binary
//! (WGFEEL_NATIVE_WG or /usr/bin/wg), and the wireguard module.
#![cfg(target_os = "linux")]

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{
    env, fs,
    io::{ErrorKind, Write},
    net::{SocketAddr, UdpSocket},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const NATIVE: u16 = 31402;
const BRIDGE: u16 = 31401;
const OUTSIDE: &str = "outside";
const IN4: &str = "10.249.1.1";
const OUT4: &str = "10.249.1.2";
const IN6: &str = "fdc4:123::1";
const OUT6: &str = "fdc4:123::2";

fn cmd(outside: bool, program: &str, args: &[&str]) -> Command {
    let mut cmd = if outside {
        let mut cmd = Command::new("/usr/bin/ip");
        cmd.args(["netns", "exec", OUTSIDE, program]);
        cmd
    } else {
        Command::new(program)
    };
    cmd.args(args);
    cmd
}

fn run(outside: bool, program: &str, args: &[&str]) -> String {
    let output = cmd(outside, program, args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn ip(outside: bool, args: &[&str]) {
    run(outside, "/usr/bin/ip", args);
}

fn nft(outside: bool, rules: &str) {
    let mut child = cmd(outside, "/usr/bin/nft", &["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(rules.as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "nft rejected the test rules"
    );
}

fn counter(outside: bool, name: &str) -> u64 {
    let response = run(
        outside,
        "/usr/bin/nft",
        &["-j", "list", "counter", "inet", "observer", name],
    );
    let response: Value = serde_json::from_str(&response).unwrap();
    response["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|entry| entry["counter"]["packets"].as_u64())
        .unwrap()
}

fn send(source: SocketAddr, destination: SocketAddr) {
    let socket = UdpSocket::bind(source).unwrap();
    if let Err(error) = socket.send_to(b"guard test", destination) {
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}");
    }
}

#[test]
#[ignore = "helper launched in the disposable outside network namespace"]
fn send_guard_datagram() {
    assert_isolated();
    send(
        env::var("GUARD_SOURCE").unwrap().parse().unwrap(),
        env::var("GUARD_DESTINATION").unwrap().parse().unwrap(),
    );
}

fn send_from(from_outside: bool, source: SocketAddr, destination: SocketAddr) {
    if from_outside {
        let test = env::current_exe().unwrap();
        let result = cmd(
            true,
            test.to_str().unwrap(),
            &["--ignored", "--exact", "send_guard_datagram"],
        )
        .env("GUARD_SOURCE", source.to_string())
        .env("GUARD_DESTINATION", destination.to_string())
        .output()
        .unwrap();
        assert!(result.status.success(), "outside UDP sender failed");
    } else {
        send(source, destination);
    }
}

fn probe(
    from_outside: bool,
    to_outside: bool,
    source: SocketAddr,
    destination: SocketAddr,
    delivered: bool,
) {
    let before = counter(to_outside, "delivered");
    send_from(from_outside, source, destination);
    assert_eq!(
        counter(to_outside, "delivered"),
        before + u64::from(delivered),
        "{source} -> {destination}"
    );
}

fn ping(outside: bool, family: &str, address: &str, passes: bool) {
    let output = cmd(
        outside,
        "/usr/bin/ping",
        &[family, "-n", "-c", "1", "-w", "1", address],
    )
    .output()
    .unwrap();
    assert_eq!(
        output.status.success(),
        passes,
        "ping {family} {address}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_isolated() {
    assert_ne!(
        fs::read_link("/proc/self/ns/net").unwrap(),
        PathBuf::from(env::var_os("GUARD_HOST_NETNS").unwrap())
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/mnt").unwrap(),
        PathBuf::from(env::var_os("GUARD_HOST_MNTNS").unwrap())
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/user").unwrap(),
        PathBuf::from(env::var_os("GUARD_HOST_USERNS").unwrap())
    );
}

fn public(seed: u8) -> String {
    let key = aws_lc_rs::agreement::PrivateKey::from_private_key(
        &aws_lc_rs::agreement::X25519,
        &[seed; 32],
    )
    .unwrap();
    STANDARD.encode(key.compute_public_key().unwrap())
}

fn write_key(path: &Path, seed: u8) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    writeln!(file, "{}", STANDARD.encode([seed; 32])).unwrap();
}

fn kernel_link(
    wg: &str,
    interface: &str,
    key: &Path,
    port: u16,
    remote: u8,
    routes: &str,
    endpoint_port: u16,
) {
    ip(false, &["link", "add", interface, "type", "wireguard"]);
    run(
        false,
        wg,
        &[
            "set",
            interface,
            "private-key",
            key.to_str().unwrap(),
            "listen-port",
            &port.to_string(),
            "peer",
            &public(remote),
            "allowed-ips",
            routes,
            "endpoint",
            &format!("127.0.0.1:{endpoint_port}"),
        ],
    );
}

fn hook(profile: &str, name: &str, wg: &str, expect_success: bool) {
    let line = profile
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name} = ")))
        .unwrap();
    let path = format!(
        "{}:/usr/bin:/bin",
        Path::new(wg).parent().unwrap().display()
    );
    let output = Command::new("/usr/bin/bash")
        .args(["-c", &line.replace("%i", "guardwg")])
        .env("PATH", path)
        .output()
        .unwrap();
    assert_eq!(
        output.status.success(),
        expect_success,
        "{name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn exercise(rules: &Path) {
    assert_isolated();
    run(false, "/usr/bin/mount", &["--make-rprivate", "/"]);
    run(false, "/usr/bin/mount", &["-t", "tmpfs", "tmpfs", "/run"]);
    run(false, "/usr/bin/mount", &["-t", "sysfs", "sysfs", "/sys"]);
    ip(false, &["netns", "add", OUTSIDE]);
    // Both test underlay sockets live on this namespace's loopback. Moving
    // the second interface produces a real, independently observable fallback
    // path without touching external interfaces or requiring a veth module.
    let wg = env::var("WGFEEL_NATIVE_WG").unwrap_or_else(|_| "/usr/bin/wg".into());
    write_key(&rules.with_file_name("lan.key"), 81);
    write_key(&rules.with_file_name("uplink.key"), 97);
    kernel_link(
        &wg,
        "lan",
        &rules.with_file_name("lan.key"),
        46101,
        97,
        "0.0.0.0/0,::/0",
        46102,
    );
    kernel_link(
        &wg,
        "uplink",
        &rules.with_file_name("uplink.key"),
        46102,
        81,
        "0.0.0.0/0,::/0",
        46101,
    );
    ip(false, &["link", "set", "uplink", "netns", OUTSIDE]);
    for (outside, dev, v4, v6, gateway4, gateway6, local4, local6) in [
        (
            false,
            "lan",
            "198.18.0.1/30",
            "fd00:feed::1/64",
            "198.18.0.2",
            "fd00:feed::2",
            IN4,
            IN6,
        ),
        (
            true,
            "uplink",
            "198.18.0.2/30",
            "fd00:feed::2/64",
            "198.18.0.1",
            "fd00:feed::1",
            OUT4,
            OUT6,
        ),
    ] {
        ip(outside, &["link", "set", "lo", "up"]);
        ip(outside, &["link", "set", dev, "up"]);
        ip(outside, &["addr", "add", v4, "dev", dev]);
        ip(outside, &["-6", "addr", "add", v6, "dev", dev, "nodad"]);
        ip(outside, &["route", "add", "default", "via", gateway4]);
        ip(outside, &["-6", "route", "add", "default", "via", gateway6]);
        ip(
            outside,
            &["addr", "add", &format!("{local4}/32"), "dev", "lo"],
        );
        ip(
            outside,
            &[
                "-6",
                "addr",
                "add",
                &format!("{local6}/128"),
                "dev",
                "lo",
                "nodad",
            ],
        );
        nft(
            outside,
            "add table inet observer\nadd counter inet observer delivered\nadd chain inet observer input { type filter hook input priority 10; policy accept; }\nadd rule inet observer input udp dport { 31401, 31402, 35100, 35101 } counter name delivered\n",
        );
    }
    for (outside, v4, v6) in [(false, OUT4, OUT6), (true, IN4, IN6)] {
        ping(outside, "-4", v4, true);
        ping(outside, "-6", v6, true);
    }
    let profile = fs::read_to_string(rules.with_file_name("guardwg.conf")).unwrap();
    nft(false, &fs::read_to_string(rules).unwrap());
    ping(false, "-4", OUT4, false); // Standalone boot rules start closed.
    hook(&profile, "PreUp", &wg, true);
    write_key(&rules.with_file_name("peer.key"), 13);
    kernel_link(
        &wg,
        "guardwg",
        &rules.with_file_name("inner.key"),
        NATIVE,
        13,
        &format!("{OUT4}/32,{OUT6}/128"),
        BRIDGE,
    );
    kernel_link(
        &wg,
        "peerwg",
        &rules.with_file_name("peer.key"),
        BRIDGE,
        12,
        &format!("{IN4}/32,{IN6}/128"),
        NATIVE,
    );
    ip(false, &["link", "set", "peerwg", "netns", OUTSIDE]);
    for (outside, dev, own4, own6, peer4, peer6) in [
        (false, "guardwg", IN4, IN6, OUT4, OUT6),
        (true, "peerwg", OUT4, OUT6, IN4, IN6),
    ] {
        ip(outside, &["link", "set", dev, "up"]);
        ip(
            outside,
            &[
                "route",
                "add",
                &format!("{peer4}/32"),
                "dev",
                dev,
                "src",
                own4,
            ],
        );
        ip(
            outside,
            &[
                "-6",
                "route",
                "add",
                &format!("{peer6}/128"),
                "dev",
                dev,
                "src",
                own6,
            ],
        );
    }
    ping(false, "-4", OUT4, false);
    hook(&profile, "PostUp", &wg, true);
    for (outside, v4, v6) in [(false, OUT4, OUT6), (true, IN4, IN6)] {
        ping(outside, "-4", v4, true);
        ping(outside, "-6", v6, true);
    }
    // A validated peer may send to this device's protected IP only.
    nft(
        false,
        "add counter inet observer inner\nadd rule inet observer input iifname \"guardwg\" udp dport 35101 counter name inner\n",
    );
    // Observe forwarding after the guard, then drop the control datagram so
    // the two fallback default routes cannot circulate it.
    fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").unwrap();
    nft(
        false,
        "add counter inet observer transit\nadd chain inet observer transit_hook { type filter hook forward priority 10; policy accept; }\nadd rule inet observer transit_hook ip daddr 192.0.2.100 udp dport 35101 counter name transit drop\n",
    );
    let transit = "192.0.2.100:35101".parse().unwrap();
    send_from(true, "198.18.0.2:35100".parse().unwrap(), transit);
    assert_eq!(counter(false, "transit"), 1);
    let source = format!("{OUT4}:35100").parse().unwrap();
    send_from(true, source, format!("{IN4}:35101").parse().unwrap());
    assert_eq!(counter(false, "inner"), 1);
    run(
        true,
        &wg,
        &[
            "set",
            "peerwg",
            "peer",
            &public(12),
            "allowed-ips",
            &format!("{IN4}/32,{IN6}/128,198.18.0.1/32,192.0.2.100/32"),
        ],
    );
    ip(
        true,
        &[
            "route",
            "add",
            "198.18.0.1/32",
            "dev",
            "peerwg",
            "src",
            OUT4,
        ],
    );
    send_from(true, source, "198.18.0.1:35101".parse().unwrap());
    assert_eq!(counter(false, "inner"), 1);
    ip(
        true,
        &[
            "route",
            "add",
            "192.0.2.100/32",
            "dev",
            "peerwg",
            "src",
            OUT4,
        ],
    );
    send_from(true, source, transit);
    assert_eq!(counter(false, "transit"), 1);
    hook(&profile, "PreDown", &wg, true);
    ping(false, "-6", OUT6, false);
    hook(&profile, "PostUp", &wg, true);
    // A link disappearing without PreDown must not authorize its replacement.
    ip(false, &["link", "del", "guardwg"]);
    ip(true, &["link", "del", "peerwg"]);
    for (family, remote) in [("-4", OUT4), ("-6", OUT6)] {
        assert!(run(false, "/usr/bin/ip", &[family, "route", "get", remote]).contains("dev lan"));
    }
    for (outside, v4, v6, control4, control6) in [
        (false, OUT4, OUT6, "198.18.0.2", "fd00:feed::2"),
        (true, IN4, IN6, "198.18.0.1", "fd00:feed::1"),
    ] {
        ping(outside, "-4", control4, true);
        ping(outside, "-6", control6, true);
        ping(outside, "-4", v4, false);
        ping(outside, "-6", v6, false);
    }
    ip(false, &["link", "set", "lan", "down"]);
    ip(false, &["link", "set", "lan", "name", "guardwg"]);
    ip(false, &["link", "set", "guardwg", "up"]);
    ip(
        false,
        &["addr", "replace", "198.18.0.1/30", "dev", "guardwg"],
    );
    ip(
        false,
        &[
            "-6",
            "addr",
            "replace",
            "fd00:feed::1/64",
            "dev",
            "guardwg",
            "nodad",
        ],
    );
    ip(false, &["route", "replace", "default", "via", "198.18.0.2"]);
    ip(
        false,
        &["-6", "route", "replace", "default", "via", "fd00:feed::2"],
    );
    hook(&profile, "PostUp", &wg, false); // This interface has different WG keys.
    ping(false, "-4", "198.18.0.2", true);
    ping(false, "-6", "fd00:feed::2", true);
    ping(false, "-4", OUT4, false);
    ping(true, "-6", IN6, false);
    for (from, to, source, destination, expected) in [
        (false, true, "198.18.0.1:35100", "198.18.0.2:35101", true),
        (true, false, "198.18.0.2:35101", "198.18.0.1:35100", true),
        (false, true, "198.18.0.1:31402", "198.18.0.2:31401", false),
        (true, false, "198.18.0.2:31401", "198.18.0.1:31402", false),
        (
            false,
            true,
            "[fd00:feed::1]:31402",
            "[fd00:feed::2]:31401",
            false,
        ),
        (
            true,
            false,
            "[fd00:feed::2]:31401",
            "[fd00:feed::1]:31402",
            false,
        ),
        (false, false, "127.0.0.1:31401", "127.0.0.1:31402", true),
        (false, false, "127.0.0.1:31402", "127.0.0.1:31401", true),
        (false, false, "127.0.0.1:35100", "127.0.0.1:31402", false),
        (false, false, "127.0.0.1:31402", "127.0.0.1:35100", false),
        (false, false, "[::1]:31401", "[::1]:31402", false),
    ] {
        probe(
            from,
            to,
            source.parse().unwrap(),
            destination.parse().unwrap(),
            expected,
        );
    }
}

#[test]
#[ignore = "helper launched only inside disposable mount, user and network namespaces"]
fn exercise_guard_in_namespace() {
    exercise(Path::new(&env::var_os("GUARD_RULES").unwrap()));
}

fn record(device: &str, suffix: u8, protected4: &str, protected6: &str) -> String {
    format!(
        r#"{{"version":1,"network":"test","device":"{device}","transport_public_key":"{}","transport_ipv4":"10.203.0.{suffix}","public_key":"{}","ipv4":"{protected4}","ipv6":"{protected6}"}}"#,
        STANDARD.encode([suffix; 32]),
        public(suffix + 10)
    )
}

#[test]
#[ignore = "requires disposable Linux network namespaces and nftables"]
fn native_guard_blocks_default_route_fallback_and_remote_listen_port() {
    let root = env::temp_dir().join(format!("wgfeel-linux-guard-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    write_key(&root.join("inner.key"), 12);
    fs::write(root.join("local"), record("a", 2, IN4, IN6)).unwrap();
    let remote = record("b", 3, OUT4, OUT6);
    fs::write(root.join("remote"), &remote).unwrap();
    let fingerprint = STANDARD.encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        remote.as_bytes(),
    ));
    let client = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_wgfeel"))
            .current_dir(&root)
            .args(["client", "peer"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    client(&[
        "confirm",
        "--local",
        "local",
        "--from-file",
        "remote",
        "--fingerprint",
        &fingerprint,
        "--out",
        "trusted",
    ]);
    client(&[
        "guard",
        "--local",
        "local",
        "--peer",
        "trusted",
        "--interface",
        "guardwg",
        "--listen",
        &format!("127.0.0.1:{BRIDGE}"),
        "--native-peer",
        &format!("127.0.0.1:{NATIVE}"),
        "--out",
        "rules.nft",
    ]);
    client(&[
        "profile",
        "--local",
        "local",
        "--peer",
        "trusted",
        "--private-key-file",
        "inner.key",
        "--listen",
        "127.0.0.1:31401",
        "--native-peer",
        "127.0.0.1:31402",
        "--out",
        "guardwg.conf",
    ]);
    let result = Command::new("/usr/bin/timeout")
        .args([
            "35",
            "/usr/bin/unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--",
        ])
        .arg(env::current_exe().unwrap())
        .args([
            "--exact",
            "--ignored",
            "exercise_guard_in_namespace",
            "--nocapture",
        ])
        .env(
            "GUARD_HOST_NETNS",
            fs::read_link("/proc/self/ns/net").unwrap(),
        )
        .env(
            "GUARD_HOST_MNTNS",
            fs::read_link("/proc/self/ns/mnt").unwrap(),
        )
        .env(
            "GUARD_HOST_USERNS",
            fs::read_link("/proc/self/ns/user").unwrap(),
        )
        .env("GUARD_RULES", root.join("rules.nft"))
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
