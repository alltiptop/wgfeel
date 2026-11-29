use super::public_key;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io::{self, Write},
    net::IpAddr,
};
use wgfeel_core::{DNS_ZONE, DevicePrivateKey, IpPrefix};
use wgfeel_management::ProfileParameters;
use zeroize::Zeroizing;

pub(super) fn render(
    parameters: &ProfileParameters,
    key: &DevicePrivateKey,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let p = parameters.fields();
    if public_key(key).map_err(io::Error::other)? != p.device_public_key.x25519_coordinate() {
        return Err(io::Error::other(
            "device private key does not match the registered public key",
        ));
    }
    let mut output = Zeroizing::new(Vec::new());
    output.extend_from_slice(b"[Interface]\nPrivateKey = ");
    let private_field = output.len()..output.len() + 44;
    output.resize(private_field.end, 0);
    output.extend_from_slice(b"\nAddress = ");
    for (index, &address) in p.addresses.iter().enumerate() {
        if index > 0 {
            output.extend_from_slice(b", ");
        }
        let prefix = if IpPrefix::internal_v4().contains(address) {
            IpPrefix::internal_v4()
        } else {
            IpPrefix::host(address)
        };
        write!(output, "{address}/{}", prefix.length())?;
    }
    writeln!(output)?;
    if !p.dns.is_empty() {
        writeln!(output, "DNS = {}", joined(&p.dns))?;
    }
    writeln!(output, "# Split DNS: {DNS_ZONE} via {}", p.internal_dns)?;
    for entry in &p.split_dns {
        writeln!(
            output,
            "# Split DNS: {} via {}",
            entry.zone.as_str(),
            joined(&entry.servers)
        )?;
    }
    let allowed = &p.peers[0].allowed_ips;
    if p.addresses.iter().any(IpAddr::is_ipv6)
        && allowed
            .iter()
            .any(|prefix| prefix.network().is_ipv4() && prefix.length() == 0)
        && !allowed
            .iter()
            .any(|prefix| prefix.network().is_ipv6() && prefix.length() == 0)
    {
        writeln!(
            output,
            "# IPv6 internet traffic remains outside the tunnel."
        )?;
    }
    if let Some(hostname) = &p.hostname {
        writeln!(output, "# available at {hostname}.{DNS_ZONE}")?;
    }
    writeln!(output, "MTU = {}", p.mtu)?;
    for peer in &p.peers {
        let id = peer.node_id.as_str();
        match peer.hostname.as_deref().filter(|name| *name != id) {
            Some(name) => writeln!(output, "\n# Node: {name} ({id})")?,
            None => writeln!(output, "\n# Node: {id}")?,
        }
        writeln!(
            output,
            "[Peer]\nPublicKey = {}",
            STANDARD.encode(peer.public_key.as_bytes())
        )?;
        for (ipv4, family) in [(true, "IPv4"), (false, "IPv6")] {
            for (i, endpoint) in peer
                .endpoints
                .iter()
                .filter(|a| a.is_ipv4() == ipv4)
                .enumerate()
            {
                if i == 0 {
                    writeln!(output, "# {family}")?;
                }
                let prefix = if Some(endpoint) == peer.endpoints.first() {
                    ""
                } else {
                    "# "
                };
                writeln!(output, "{prefix}Endpoint = {endpoint}")?;
            }
        }
        if !peer.allowed_ips.is_empty() {
            writeln!(
                output,
                "AllowedIPs = {}\nPersistentKeepalive = 25",
                joined(&peer.allowed_ips)
            )?;
        }
    }
    // Finish all allocations before writing private bytes.
    STANDARD
        .encode_slice(key.expose_bytes(), &mut output[private_field])
        .map_err(io::Error::other)?;
    Ok(output)
}

fn joined<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn local_profile_matches_registered_key_and_preserves_routes_dns_and_preferred_endpoints() {
        let key = DevicePrivateKey::new([91; 32]).unwrap();
        let public =
            gotatun::x25519::PublicKey::from(&gotatun::x25519::StaticSecret::from([91; 32]));
        let home = STANDARD.encode([41; 32]);
        let secondary = STANDARD.encode([42; 32]);
        let mut fields = json!({
            "revision": 7, "user_id": "alice", "network_id": "a", "device_id": "laptop",
            "device_public_key": STANDARD.encode(public.as_bytes()),
            "addresses": ["10.203.0.2", "fd77:77::2"], "hostname": "laptop", "mtu": 1280,
            "dns": ["192.0.2.53", "fd00::53"], "internal_dns": "10.203.0.1",
            "split_dns": [{"zone": "corp.example", "servers": ["10.77.0.53", "fd77::53"]}],
            "peers": [
                {"node_id": "one", "hostname": "oslo.example", "public_key": home,
                 "endpoints": ["[2001:db8::3]:51820","192.0.2.3:51820","[2001:db8::4]:51821"],
                 "allowed_ips": ["0.0.0.0/0", "fd77:77::/64", "10.77.0.4/32"]},
                {"node_id": "two", "public_key": secondary,
                 "endpoints": ["192.0.2.2:51820"], "allowed_ips": []}
            ]
        });
        let parse = |fields: &serde_json::Value| {
            ProfileParameters::from_json(&serde_json::to_vec(fields).unwrap()).unwrap()
        };
        let params = parse(&fields);
        let profile = render(&params, &key).unwrap();
        let expected = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.203.0.2/16, fd77:77::2/128\n\
             DNS = 192.0.2.53, fd00::53\n# Split DNS: feel.internal via 10.203.0.1\n\
             # Split DNS: corp.example via 10.77.0.53, fd77::53\n\
             # IPv6 internet traffic remains outside the tunnel.\n\
             # available at laptop.feel.internal\nMTU = 1280\n\n\
             # Node: oslo.example (one)\n[Peer]\nPublicKey = {home}\n\
             # IPv4\n# Endpoint = 192.0.2.3:51820\n# IPv6\nEndpoint = [2001:db8::3]:51820\n\
             # Endpoint = [2001:db8::4]:51821\n\
             AllowedIPs = 0.0.0.0/0, fd77:77::/64, 10.77.0.4/32\nPersistentKeepalive = 25\n\n\
             # Node: two\n[Peer]\nPublicKey = {secondary}\n# IPv4\nEndpoint = 192.0.2.2:51820\n",
            STANDARD.encode([91; 32])
        );
        assert_eq!(profile.as_slice(), expected.as_bytes());
        let wrong_key = DevicePrivateKey::new([92; 32]).unwrap();
        assert_eq!(
            render(&params, &wrong_key).unwrap_err().to_string(),
            "device private key does not match the registered public key"
        );

        fields["addresses"] = json!(["10.77.0.4"]);
        fields["dns"] = json!([]);
        fields["split_dns"] = json!([]);
        fields["peers"][0]["allowed_ips"] = json!(["10.203.0.0/16"]);
        let profile = render(&parse(&fields), &key).unwrap();
        let text = std::str::from_utf8(&profile).unwrap();
        assert!(text.contains("\nAddress = 10.77.0.4/32\n"));
        assert!(!text.contains("\nDNS = ") && !text.contains("IPv6 internet"));
    }
}
