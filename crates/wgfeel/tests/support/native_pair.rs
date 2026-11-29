//! Opt-in Linux reference: two kernel WireGuard clients, two local bridges,
//! and one policy-enforcing wgfeel entry socket. The kernel sockets are born
//! in the disposable outer namespace. Each interface and application then lives
//! in its own network namespace. Kernel SNAT first assigns distinct public
//! tuples, then both mappings expire and the peers roam to one shared address.
//! Run `native_pair::kernel_pair_reference -- --ignored --exact` in the
//! `wgfeel` package's `gateway` test with WGFEEL_PAIR_TEST_WG set to an absolute reviewed wg.
//! Requires the WireGuard, iptable_nat, xt_nat, xt_tcpudp and conntrack modules
//! loaded, iproute2, iptables-legacy, util-linux, bubblewrap and private user namespaces.
use super::*;
use std::{
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};
use wgfeel_core::DevicePrivateKey;
use wgfeel_test_support::{ManagedChild, ProcessLimits, ProcessSpec};
use wgfeel_wireguard::client_transport::{ClientTransport, ClientTransportConfig};

const WG: &str = "WGFEEL_PAIR_TEST_WG";
const ROLE: &str = "WGFEEL_PAIR_TEST_ROLE";
const HOST_NET: &str = "WGFEEL_PAIR_TEST_HOST_NET";
const HOST_MOUNT: &str = "WGFEEL_PAIR_TEST_HOST_MOUNT";
const MARKER: &[u8] = b"GET /paired-kernel-fixture HTTP/1.0\r\n\r\n";
const REPLY: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 19\r\n\r\npaired through wire";
const DEADLINE: Duration = Duration::from_secs(30);

fn launch(program: &str, prefix: Vec<OsString>, test: &str, role: &str) -> ManagedChild {
    let mut args = prefix;
    args.push(std::env::current_exe().unwrap().into());
    args.extend(
        [
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(Into::into),
    );
    let current_namespace = |kind: &str| {
        fs::read_link(format!("/proc/self/ns/{kind}"))
            .unwrap()
            .into_os_string()
    };
    let env = vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        (
            WG.into(),
            std::env::var_os(WG)
                .expect("set WGFEEL_PAIR_TEST_WG to the reviewed absolute wg executable"),
        ),
        (ROLE.into(), role.into()),
        (
            HOST_NET.into(),
            std::env::var_os(HOST_NET).unwrap_or_else(|| current_namespace("net")),
        ),
        (
            HOST_MOUNT.into(),
            std::env::var_os(HOST_MOUNT).unwrap_or_else(|| current_namespace("mnt")),
        ),
    ];
    ManagedChild::spawn(
        ProcessSpec::new(program.into(), args, env, None),
        ProcessLimits {
            max_stdout_bytes: 8192,
            max_stderr_bytes: 8192,
        },
    )
    .unwrap()
}

fn guard() {
    for (kind, var) in [("net", HOST_NET), ("mnt", HOST_MOUNT)] {
        assert_ne!(
            fs::read_link(format!("/proc/self/ns/{kind}")).unwrap(),
            PathBuf::from(std::env::var_os(var).unwrap()),
            "fixture requires disposable namespaces"
        );
    }
    assert!(
        fs::read_to_string("/proc/modules")
            .unwrap()
            .lines()
            .any(|line| line.split_whitespace().next() == Some("wireguard")),
        "kernel module must already be loaded"
    );
}

fn command(program: &str, args: &[&str]) {
    guard();
    let status = Command::new(program).args(args).status().unwrap();
    assert!(
        status.success(),
        "{} failed during fixture configuration",
        program
    );
}

fn ip(args: &[&str]) {
    command("/usr/bin/ip", args);
}

fn ip_in(namespace: &str, args: &[&str]) {
    let net = format!("--net=/run/netns/{namespace}");
    let mut scoped = vec![net.as_str(), "--", "/usr/bin/ip"];
    scoped.extend_from_slice(args);
    command("/usr/bin/nsenter", &scoped);
}

fn nat_mapping(host: u8, public_ip: &str, port: u16) {
    let inside_port = 41000 + u16::from(host);
    command(
        "/usr/bin/iptables-legacy",
        &[
            "-t",
            "nat",
            "-I",
            "POSTROUTING",
            "1",
            "-s",
            "127.0.0.1",
            "-d",
            "127.0.0.1",
            "-p",
            "udp",
            "--sport",
            &inside_port.to_string(),
            "--dport",
            "51820",
            "-j",
            "SNAT",
            "--to-source",
            &format!("{public_ip}:{port}"),
        ],
    );
}

fn assert_snat_used(expected: [&str; 2]) {
    guard();
    let output = Command::new("/usr/bin/iptables-legacy-save")
        .args(["-c", "-t", "nat"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let rules = std::str::from_utf8(&output.stdout).unwrap();
    for tuple in expected {
        let selector = format!("--to-source {tuple}");
        let rule = rules
            .lines()
            .find(|line| line.ends_with(&selector))
            .expect("installed SNAT mapping");
        let (packets, _) = rule.strip_prefix('[').unwrap().split_once(':').unwrap();
        assert!(
            packets.parse::<u64>().unwrap() > 0,
            "no packets used {tuple}"
        );
    }
}

#[test]
#[ignore = "requires a reviewed wg binary and disposable user, mount and network namespaces"]
fn kernel_pair_reference() {
    // The control socket requires trusted ancestors all the way to /. A fresh
    // root belongs to this user namespace even when the host root is unmapped.
    let mut args: Vec<OsString> = "--unshare-user --uid 0 --gid 0 --unshare-net --unshare-pid
        --cap-add CAP_NET_ADMIN --cap-add CAP_NET_RAW --cap-add CAP_SYS_ADMIN
        --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run --symlink /run /var/run
        --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind-try /lib64 /lib64"
        .split_ascii_whitespace()
        .map(Into::into)
        .collect();
    for executable in [
        std::env::current_exe().unwrap(),
        env!("CARGO_BIN_EXE_wgfeel").into(),
        std::env::var_os(WG)
            .expect("set WGFEEL_PAIR_TEST_WG")
            .into(),
    ] {
        args.extend([
            "--ro-bind".into(),
            executable.clone().into(),
            executable.into(),
        ]);
    }
    args.push("--".into());
    let child = launch(
        "/usr/bin/bwrap",
        args,
        "native_pair::kernel_entry_helper",
        "entry",
    );
    let output = child.wait(Duration::from_secs(60)).unwrap();
    assert!(
        output.status.success(),
        "kernel pair fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output
            .stdout
            .windows(b"kernel-pair-accepted".len())
            .any(|w| w == b"kernel-pair-accepted")
    );
}

#[test]
#[ignore = "private entry helper for the kernel pair reference"]
fn kernel_entry_helper() {
    assert_eq!(std::env::var(ROLE).as_deref(), Ok("entry"));
    guard();
    ip(&["link", "set", "lo", "up"]);
    // Refuse to auto-load modules into the host kernel.
    let modules = fs::read_to_string("/proc/modules").unwrap();
    for module in ["iptable_nat", "xt_nat", "xt_tcpudp", "nf_conntrack"] {
        assert!(
            modules
                .lines()
                .any(|l| l.split_whitespace().next() == Some(module)),
            "NAT fixture requires already-loaded {module}"
        );
    }
    nat_mapping(1, "127.0.0.10", 42001);
    nat_mapping(2, "127.0.0.11", 42002);
    for timeout in ["udp_timeout", "udp_timeout_stream"] {
        command(
            "/usr/bin/sysctl",
            &["-qw", &format!("net.netfilter.nf_conntrack_{timeout}=1")],
        );
    }
    let wg = PathBuf::from(std::env::var_os(WG).unwrap());
    assert!(wg.is_absolute() && wg.is_file());
    let wg = wg.to_str().unwrap();
    for name in ["pair-a", "pair-b"] {
        ip(&["netns", "add", name]);
        ip(&["link", "add", name, "type", "wireguard"]);
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(Path::new("/run").join(name))
            .unwrap();
        assert!(
            Command::new(wg)
                .arg("genkey")
                .stdout(Stdio::from(file))
                .status()
                .unwrap()
                .success()
        );
    }
    for (name, remote, host, dest, native_port, bridge_port) in [
        ("pair-a", "pair-b", 1, 2, 40401, 40411),
        ("pair-b", "pair-a", 2, 1, 40402, 40412),
    ] {
        let file = fs::File::open(Path::new("/run").join(remote)).unwrap();
        let key = Command::new(wg)
            .arg("pubkey")
            .stdin(Stdio::from(file))
            .output()
            .unwrap();
        assert!(key.status.success());
        let key = String::from_utf8(key.stdout).unwrap();
        command(
            wg,
            &[
                "set",
                name,
                "private-key",
                &format!("/run/{name}"),
                "listen-port",
                &native_port.to_string(),
                "peer",
                key.trim(),
                "allowed-ips",
                &format!("10.91.0.{dest}/32,fd91::{dest}/128"),
                "endpoint",
                &format!("127.0.0.1:{bridge_port}"),
            ],
        );
        ip(&["link", "set", name, "netns", name]);
        ip_in(name, &["link", "set", "lo", "up"]);
        ip_in(name, &["link", "set", name, "mtu", "1280", "up"]);
        ip_in(
            name,
            &["address", "add", &format!("10.91.0.{host}/32"), "dev", name],
        );
        ip_in(
            name,
            &[
                "-6",
                "address",
                "add",
                &format!("fd91::{host}/128"),
                "dev",
                name,
                "nodad",
            ],
        );
        ip_in(
            name,
            &["route", "add", &format!("10.91.0.{dest}/32"), "dev", name],
        );
        ip_in(
            name,
            &[
                "-6",
                "route",
                "add",
                &format!("fd91::{dest}/128"),
                "dev",
                name,
            ],
        );
    }
    let directory = populate(false, |net| {
        if net.id() == &network("beta") {
            net.with_device_pairs(vec![[
                DeviceId::new("first").unwrap(),
                DeviceId::new("second").unwrap(),
            ]])
            .unwrap()
        } else {
            net
        }
    });
    let mut entry = Runtime::spawn(&directory.state(), "127.0.0.1:51820");
    let address = entry.ready();
    let mut bridges = [(25, 1, 2, 40411, 40401), (26, 2, 1, 40412, 40402)].map(
        |(key, host, dest, listen, native)| {
            let port = 41000 + u16::from(host);
            command(
                "/usr/bin/sysctl",
                &[
                    "-qw",
                    &format!("net.ipv4.ip_local_port_range={port} {port}"),
                ],
            );
            ClientTransport::bind(ClientTransportConfig {
                private_key: DevicePrivateKey::new(seed(key)).unwrap(),
                entry_public_key: public(2),
                entry: address,
                local_transport: Ipv4Addr::new(10, 1, 0, host),
                peer_transport: Ipv4Addr::new(10, 1, 0, dest),
                listen: SocketAddr::from((Ipv4Addr::LOCALHOST, listen)),
                native_peer: SocketAddr::from((Ipv4Addr::LOCALHOST, native)),
            })
            .unwrap()
        },
    );
    command(
        "/usr/bin/sysctl",
        &["-qw", "net.ipv4.ip_local_port_range=32768 60999"],
    );
    let finished = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&finished);
    let worker = std::thread::spawn(move || {
        let deadline = Instant::now() + DEADLINE;
        while !stop.load(Ordering::Relaxed) {
            assert!(Instant::now() < deadline, "entry fixture timed out");
            for bridge in &mut bridges {
                bridge.poll().unwrap();
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let start_app = |name: &str, role: &str| {
        launch(
            "/usr/bin/nsenter",
            vec![format!("--net=/run/netns/{name}").into(), "--".into()],
            "native_pair::kernel_app_helper",
            role,
        )
    };
    let mut server = start_app("pair-b", "server");
    server
        .wait_for_stdout_line(b"pair-server-ready", Duration::from_secs(5))
        .unwrap();
    let mut client = start_app("pair-a", "client");
    client
        .wait_for_stdout_line(b"pair-http-complete", DEADLINE)
        .unwrap();
    server
        .wait_for_stdout_line(b"pair-http-complete", DEADLINE)
        .unwrap();
    assert_snat_used(["127.0.0.10:42001", "127.0.0.11:42002"]);
    // The first mappings expire while the devices are idle. The replacement
    // rules give both devices the same public address and independent ports.
    nat_mapping(1, "127.0.0.12", 43001);
    nat_mapping(2, "127.0.0.12", 43002);
    std::thread::sleep(Duration::from_secs(3));
    for timeout in ["udp_timeout", "udp_timeout_stream"] {
        command(
            "/usr/bin/sysctl",
            &["-qw", &format!("net.netfilter.nf_conntrack_{timeout}=60")],
        );
    }
    fs::write("/run/network-changed", []).unwrap();
    for child in [client, server] {
        let output = child.wait(DEADLINE).unwrap();
        assert!(
            output.status.success(),
            "paired application failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_snat_used(["127.0.0.12:43001", "127.0.0.12:43002"]);
    finished.store(true, Ordering::Relaxed);
    worker.join().unwrap();
    entry.signal(Signal::TERM);
    assert!(entry.finish().status.success());
    println!("kernel-pair-accepted");
}

#[test]
#[ignore = "private IPv4/IPv6 application helper for the kernel pair reference"]
fn kernel_app_helper() {
    guard();
    let server = std::env::var(ROLE).unwrap();
    let peer = "[fd91::2]:32002".parse::<SocketAddr>().unwrap();
    // A 1232-byte UDP payload creates a full 1280-byte inner IPv6 packet.
    let payload: Vec<u8> = (0..1232).map(|i| (i % 251) as u8).collect();
    let mut buffer = [0; 1233];
    let mut request = vec![0; MARKER.len()];
    let mut response = vec![0; REPLY.len()];
    let network_change = || {
        println!("\npair-http-complete");
        std::io::stdout().flush().unwrap();
        let start = Instant::now();
        while !Path::new("/run/network-changed").exists() {
            assert!(start.elapsed() < DEADLINE);
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    if server == "server" {
        let tcp = TcpListener::bind(("10.91.0.2", 32001)).unwrap();
        let udp = UdpSocket::bind(peer).unwrap();
        udp.set_read_timeout(Some(DEADLINE)).unwrap();
        println!("\npair-server-ready");
        std::io::stdout().flush().unwrap();
        let (mut conn, from) = tcp.accept().unwrap();
        assert_eq!(from.ip().to_string(), "10.91.0.1");
        conn.read_exact(&mut request).unwrap();
        assert_eq!(request, MARKER);
        conn.write_all(REPLY).unwrap();
        drop(conn);
        network_change();
        udp.send_to(b"ready", "[fd91::1]:32003").unwrap();
        let (length, source) = udp.recv_from(&mut buffer).unwrap();
        assert_eq!(source.ip().to_string(), "fd91::1");
        assert_eq!(&buffer[..length], payload);
        udp.send_to(&payload, source).unwrap();
    } else {
        assert_eq!(server, "client");
        let mut conn =
            TcpStream::connect_timeout(&"10.91.0.2:32001".parse().unwrap(), DEADLINE).unwrap();
        conn.write_all(MARKER).unwrap();
        conn.read_exact(&mut response).unwrap();
        assert_eq!(response, REPLY);
        drop(conn);
        let udp = UdpSocket::bind("[fd91::1]:32003").unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        network_change();
        let deadline = Instant::now() + DEADLINE;
        loop {
            assert!(Instant::now() < deadline);
            udp.send_to(&payload, peer).unwrap();
            match udp.recv_from(&mut buffer) {
                Ok((length, source)) => {
                    assert_eq!(source, peer);
                    if &buffer[..length] == b"ready" {
                        continue;
                    }
                    assert_eq!(&buffer[..length], payload);
                    break;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) => panic!("UDP exchange failed: {e}"),
            }
        }
    }
}
