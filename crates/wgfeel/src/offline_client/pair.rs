//! Device-owned public bindings. The service never supplies a trusted binding.
use super::*;
use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    io::{self, IsTerminal},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};
use wgfeel_core::{DeviceId, DevicePublicKey, IpPrefix, NetworkId};
use wgfeel_management::{ProfileParameters, registration_public_key};
use wgfeel_wireguard::client_transport::{ClientTransportConfig, run_while};
mod guard;

const MAX_RECORD: usize = 4096;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Peer {
    version: u8,
    network: NetworkId,
    device: DeviceId,
    transport_public_key: String,
    transport_ipv4: Ipv4Addr,
    public_key: String,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
}

fn parse_key(value: &str) -> Result<DevicePublicKey, &'static str> {
    let raw = wgfeel_protocol::decode_key(value)?;
    let key = registration_public_key(*raw).map_err(|_| "invalid peer public key")?;
    if key.as_bytes() != &*raw {
        return Err("noncanonical peer public key");
    }
    Ok(key)
}

impl Peer {
    fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || self.ipv4.is_none() && self.ipv6.is_none()
            || parse_key(&self.public_key)? == parse_key(&self.transport_public_key)?
            || !wgfeel_core::pair_transport_address(self.transport_ipv4)
            || self.ipv4.is_some_and(|ip| {
                !ip.is_private()
                    || ip == self.transport_ipv4
                    || IpPrefix::internal_v4().contains(ip.into())
            })
            || self.ipv6.is_some_and(|ip| {
                !ip.is_unique_local() || IpPrefix::internal_v6().contains(ip.into())
            })
        {
            return Err(
                "invalid pair identity or address; use separate keys and protected private addresses",
            );
        }
        Ok(())
    }
    fn matches(&self, params: &ProfileParameters) -> bool {
        self.network == *params.network_id()
            && self.device == *params.device_id()
            && self.transport_public_key == STANDARD.encode(params.device_public_key().as_bytes())
            && params
                .addresses()
                .contains(&IpAddr::V4(self.transport_ipv4))
    }
    fn prefixes(&self) -> String {
        self.ipv4
            .iter()
            .map(|ip| format!("{ip}/32"))
            .chain(self.ipv6.iter().map(|ip| format!("{ip}/128")))
            .collect::<Vec<_>>()
            .join(", ")
    }
    fn fingerprint(&self) -> Result<String, &'static str> {
        // Fixed struct shape and canonical keys/IP addresses bind every field,
        // including both identities and both roles, to the out-of-band comparison.
        let bytes = serde_json::to_vec(self).map_err(|_| "cannot encode public identity")?;
        Ok(STANDARD.encode(digest(&SHA256, &bytes).as_ref()))
    }
    fn read(path: &Path) -> Result<Self, &'static str> {
        let bytes = read_bounded(path, MAX_RECORD, false)?;
        let peer: Self =
            serde_json::from_slice(&bytes).map_err(|_| "invalid public peer record")?;
        peer.validate()?;
        Ok(peer)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustedPeer {
    local_fingerprint: String,
    confirmed_peer: Peer,
}

impl TrustedPeer {
    fn read(path: &Path, expected_local: &str) -> Result<Peer, &'static str> {
        let bytes = read_bounded(path, MAX_RECORD, true)?;
        let record: Self = serde_json::from_slice(&bytes)
            .map_err(|_| "expected a locally confirmed peer record")?;
        if record.local_fingerprint != expected_local {
            return Err("peer confirmation belongs to a different local identity");
        }
        record.confirmed_peer.validate()?;
        Ok(record.confirmed_peer)
    }
}

fn export(args: &[OsString]) -> Result<(), String> {
    let opts = Options::parse(
        args,
        &[
            "--parameters",
            "--private-key-file",
            "--ipv4",
            "--ipv6",
            "--out",
        ],
    )?;
    let params = parameters(opts.path("--parameters")?)?;
    let inner_key = device_key(opts.path("--private-key-file")?)?;
    let transport_ipv4 = params
        .addresses()
        .iter()
        .find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            _ => None,
        })
        .ok_or("pair transport requires an assigned IPv4 address")?;
    let peer = Peer {
        version: 1,
        network: params.network_id().clone(),
        device: params.device_id().clone(),
        transport_public_key: STANDARD.encode(params.device_public_key().as_bytes()),
        transport_ipv4,
        public_key: STANDARD.encode(public_key(&inner_key)?),
        ipv4: opts.optional_address("--ipv4")?,
        ipv6: opts.optional_address("--ipv6")?,
    };
    peer.validate()?;
    write_new(
        opts.path("--out")?,
        &serde_json::to_vec_pretty(&peer).map_err(|_| "cannot encode public peer record")?,
    )?;
    writeln!(io::stdout().lock(), "{}", peer.fingerprint()?)
        .map_err(|_| "cannot display peer fingerprint".into())
}

fn confirm(args: &[OsString]) -> Result<(), String> {
    let opts = Options::parse(args, &["--local", "--from-file", "--fingerprint", "--out"])?;
    let local = Peer::read(opts.path("--local")?)?;
    let peer = Peer::read(opts.path("--from-file")?)?;
    validate_pair(&local, &peer)?;
    let fingerprint = peer.fingerprint()?;
    if opts.0.contains_key("--fingerprint") {
        if opts.text("--fingerprint")? != fingerprint {
            return Err("peer fingerprint does not match".into());
        }
    } else {
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return Err(
                "supply --fingerprint from the other device through an independent channel".into(),
            );
        }
        eprintln!(
            "Network {}  Device {}  Protected IPs {}\nWireGuard public key {}\nFingerprint {}",
            peer.network.as_str(),
            peer.device.as_str(),
            peer.prefixes(),
            peer.public_key,
            fingerprint
        );
        eprint!("Compared this fingerprint on the other device? [y/N] ");
        io::stderr()
            .flush()
            .map_err(|_| "cannot prompt for peer confirmation")?;
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|_| "cannot read confirmation")?;
        if !matches!(answer.trim(), "y" | "Y") {
            return Err("peer was not confirmed".into());
        }
    }
    let default = format!("{}.{}.trusted", peer.network.as_str(), peer.device.as_str());
    let out = opts
        .0
        .get("--out")
        .map(Path::new)
        .unwrap_or(Path::new(&default));
    let bytes = serde_json::to_vec_pretty(&TrustedPeer {
        local_fingerprint: local.fingerprint()?,
        confirmed_peer: peer,
    })
    .map_err(|_| "cannot encode confirmed peer")?;
    Ok(write_new(out, &bytes)?)
}

fn pair(opts: &Options<'_>) -> Result<(Peer, Peer), String> {
    let local = Peer::read(opts.path("--local")?)?;
    let remote = TrustedPeer::read(opts.path("--peer")?, &local.fingerprint()?)?;
    validate_pair(&local, &remote)?;
    Ok((local, remote))
}

fn validate_pair(local: &Peer, remote: &Peer) -> Result<(), String> {
    if local.network != remote.network
        || local.device == remote.device
        || [
            local.transport_public_key.as_str(),
            local.public_key.as_str(),
        ]
        .iter()
        .any(|k| *k == remote.public_key || *k == remote.transport_public_key)
        || local.transport_ipv4 == remote.transport_ipv4
        || local.ipv4 == Some(remote.transport_ipv4)
        || remote.ipv4 == Some(local.transport_ipv4)
        || local.ipv4.is_some() != remote.ipv4.is_some()
        || local.ipv6.is_some() != remote.ipv6.is_some()
        || local.ipv4.is_some() && local.ipv4 == remote.ipv4
        || local.ipv6.is_some() && local.ipv6 == remote.ipv6
    {
        return Err("pair requires distinct devices, keys and addresses in one network, with matching address families".into());
    }
    Ok(())
}

fn sockets(opts: &Options<'_>) -> Result<(SocketAddr, SocketAddr), String> {
    let listen: SocketAddr = opts
        .text("--listen")?
        .parse()
        .map_err(|_| "invalid bridge loopback address")?;
    let native: SocketAddr = opts
        .text("--native-peer")?
        .parse()
        .map_err(|_| "invalid native loopback address")?;
    if !listen.ip().is_loopback()
        || listen.ip() != native.ip()
        || listen.port() == 0
        || native.port() == 0
        || listen == native
    {
        return Err("use distinct nonzero ports on the same loopback address".into());
    }
    Ok((listen, native))
}

fn profile(args: &[OsString]) -> Result<(), String> {
    let opts = Options::parse(
        args,
        &[
            "--local",
            "--peer",
            "--private-key-file",
            "--listen",
            "--native-peer",
            "--out",
        ],
    )?;
    let (local, remote) = pair(&opts)?;
    let (listen, native) = sockets(&opts)?;
    let key = device_key(opts.path("--private-key-file")?)?;
    if STANDARD.encode(public_key(&key)?) != local.public_key {
        return Err("inner private key does not match local device record".into());
    }
    let out = opts.path("--out")?;
    let interface = out
        .file_stem()
        .and_then(OsStr::to_str)
        .filter(|_| out.extension().is_some_and(|ext| ext == "conf"))
        .ok_or("output must be INTERFACE.conf")?;
    let guard = guard::rules(&local, &remote, interface, listen, native)?;
    // The locally generated hook contains validated addresses, ports and interface
    // names only. Each statement belongs to the same atomic nftables transaction.
    let hook = guard.rules.lines().collect::<Vec<_>>().join("; ");
    let table = guard.table;
    let expected_routes = remote.prefixes().replace(", ", " ");
    let active = format!(
        "test \"$(wg show %i public-key)\" = '{}' && test \"$(wg show %i peers)\" = '{}' && test \"$(wg show %i listen-port)\" = '{}' && test \"$(wg show %i allowed-ips | tr -s '[:space:],' '\\n' | LC_ALL=C sort)\" = \"$(printf '%s\\n' '{}' {expected_routes} | LC_ALL=C sort)\" && read -r idx < /sys/class/net/%i/ifindex && nft add element inet {table} active \"{{ $idx }}\"",
        local.public_key,
        remote.public_key,
        native.port(),
        remote.public_key,
    );
    let mut profile = Zeroizing::new(Vec::new());
    profile.extend_from_slice(b"[Interface]\nPrivateKey = ");
    let secret = profile.len()..profile.len() + 44;
    profile.resize(secret.end, 0);
    writeln!(&mut *profile, "\nAddress = {}\nListenPort = {}\nMTU = 1280\nPreUp = test '%i' = '{interface}' && nft '{hook}'\nPostUp = {active}\nPreDown = nft flush set inet {table} active\n\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {listen}\nPersistentKeepalive = 25",
        local.prefixes(), native.port(), remote.public_key, remote.prefixes()).map_err(|_| "cannot render pair profile")?;
    STANDARD
        .encode_slice(key.expose_bytes(), &mut profile[secret])
        .map_err(|_| "cannot encode device key")?;
    Ok(write_new(out, &profile)?)
}

fn guard_file(args: &[OsString]) -> Result<(), String> {
    let opts = Options::parse(
        args,
        &[
            "--local",
            "--peer",
            "--interface",
            "--listen",
            "--native-peer",
            "--out",
        ],
    )?;
    let (local, remote) = pair(&opts)?;
    let (listen, native) = sockets(&opts)?;
    let rules = guard::rules(&local, &remote, opts.text("--interface")?, listen, native)?;
    Ok(write_new(opts.path("--out")?, rules.rules.as_bytes())?)
}

pub(super) fn bridge(args: &[OsString]) -> Result<(), String> {
    let opts = Options::parse(
        args,
        &[
            "--local",
            "--peer",
            "--parameters",
            "--private-key-file",
            "--listen",
            "--native-peer",
        ],
    )?;
    let (local, remote) = pair(&opts)?;
    let (listen, native_peer) = sockets(&opts)?;
    let params = parameters(opts.path("--parameters")?)?;
    let private_key = device_key(opts.path("--private-key-file")?)?;
    if !local.matches(&params)
        || &public_key(&private_key)? != params.device_public_key().as_bytes()
    {
        return Err("outer private key or parameters do not match the local device record".into());
    }
    let (entry_public_key, entry) = params.home_peer()?;
    let config = ClientTransportConfig {
        private_key,
        entry_public_key,
        entry,
        local_transport: local.transport_ipv4,
        peer_transport: remote.transport_ipv4,
        listen,
        native_peer,
    };
    let pin = opts.path("--peer")?;
    let local_fingerprint = local.fingerprint()?;
    let mut last = None;
    run_while(config, || {
        let now = Instant::now();
        if last.is_some_and(|time| now.duration_since(time) < Duration::from_secs(1)) {
            return true;
        }
        last = Some(now);
        TrustedPeer::read(pin, &local_fingerprint).is_ok_and(|p| p == remote)
    })
    .map_err(|e| format!("client transport stopped: {e}"))
}

pub(super) fn run(cmd: &OsStr, args: &[OsString]) -> Result<(), String> {
    match cmd.to_str() {
        Some("export") => export(args),
        Some("confirm") => confirm(args),
        Some("profile") => profile(args),
        Some("guard") => guard_file(args),
        _ => Err("unknown client peer command".into()),
    }
}
