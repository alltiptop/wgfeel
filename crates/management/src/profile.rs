//! Public parameters for building a native WireGuard profile on the device.
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use base64::{Engine, engine::general_purpose::STANDARD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};
use wgfeel_core::*;

// Includes two device addresses, up to MAX_GATEWAYS peers with MAX_NODE_ENDPOINTS
// each, and the tenant/granted host routes and egress prefixes from one revision.
pub const MAX_PROFILE_PARAMETERS_BYTES: usize = 512 * 1024;

/// Validate a public WireGuard identity and return its canonical X25519 coordinate.
pub fn registration_public_key(bytes: [u8; 32]) -> Result<DevicePublicKey, DomainError> {
    let coordinate = DevicePublicKey::new(bytes)?.x25519_coordinate();
    // A fixed, non-secret scalar tests contributory behaviour only. AWS-LC
    // rejects all small-order points when X25519 yields an all-zero result.
    let probe =
        PrivateKey::from_private_key(&X25519, &[0x42; 32]).map_err(|_| DomainError::InvalidKey)?;
    agreement::agree(
        &probe,
        UnparsedPublicKey::new(&X25519, coordinate),
        DomainError::InvalidKey,
        |_| Ok(()),
    )?;
    DevicePublicKey::new(coordinate)
}

mod wire_key {
    use super::*;
    pub fn serialize<S: serde::Serializer>(key: &DevicePublicKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(key.as_bytes()))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<DevicePublicKey, D::Error> {
        let text = String::deserialize(d)?;
        let bytes = wgfeel_protocol::decode_key(&text).map_err(serde::de::Error::custom)?;
        registration_public_key(*bytes).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, JsonSchema)]
#[serde(transparent)]
pub struct ProfileParameters(pub(super) ProfileFields);

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ProfileParameters")]
pub struct ProfileFields {
    /// Configuration revision of every field in this response.
    #[schemars(range(min = 1))]
    pub revision: u64,
    pub user_id: ClientId,
    pub network_id: NetworkId,
    pub device_id: DeviceId,
    /// Registered WireGuard public key, in standard base64.
    #[serde(with = "wire_key")]
    #[schemars(with = "String")]
    pub device_public_key: DevicePublicKey,
    /// Device interface IPs. Native profiles use /16 for the internal IPv4 LAN
    /// and a host prefix for other addresses.
    #[schemars(length(min = 1, max = 2))]
    pub addresses: Vec<IpAddr>,
    pub hostname: Option<String>,
    #[schemars(range(min = 1280, max = 1280))]
    pub mtu: u16,
    /// System-wide DNS servers, when selected by the user's egress policy.
    pub dns: Vec<IpAddr>,
    /// Resolver for feel.internal.
    pub internal_dns: IpAddr,
    /// Additional per-zone resolvers, listed as comments in native profiles.
    pub split_dns: Vec<SplitDns>,
    /// The first peer is the assigned home entry and owns all allowed prefixes.
    pub peers: Vec<ProfilePeer>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SplitDns {
    pub zone: DnsZone,
    pub servers: Vec<IpAddr>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfilePeer {
    pub node_id: NodeId,
    pub hostname: Option<String>,
    #[serde(with = "wire_key")]
    #[schemars(with = "String")]
    pub public_key: DevicePublicKey,
    /// The first address is the preferred endpoint.
    pub endpoints: Vec<SocketAddr>,
    pub allowed_ips: Vec<IpPrefix>,
}

impl ProfileParameters {
    pub fn from_json(bytes: &[u8]) -> Result<Self, &'static str> {
        const INVALID: &str = "invalid profile parameters";
        if bytes.len() > MAX_PROFILE_PARAMETERS_BYTES {
            return Err("profile parameters too large");
        }
        let fields: ProfileFields = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
        let registration = Device::new(
            fields.device_id.clone(),
            fields.device_public_key.clone(),
            fields.addresses.clone(),
        )
        .and_then(|device| device.with_hostname(fields.hostname.clone()))
        .map_err(|_| INVALID)?;
        let serves_family = |ip: IpAddr| {
            registration
                .addresses()
                .iter()
                .any(|a| a.is_ipv4() == ip.is_ipv4())
        };
        let internal_dns = if serves_family(IpAddr::V4(DNS_IPV4)) {
            IpAddr::V4(DNS_IPV4)
        } else {
            IpAddr::V6(DNS_IPV6)
        };
        if fields.revision == 0
            || fields.mtu != 1280
            || fields.internal_dns != internal_dns
            || fields.peers.is_empty()
            || fields.peers.len() > MAX_GATEWAYS
            || fields.dns.len() > MAX_DNS_SERVERS_PER_EGRESS
            || fields.split_dns.len() > MAX_EGRESSES_PER_USER * MAX_DNS_ZONES_PER_ASSIGNMENT
        {
            return Err(INVALID);
        }
        let valid_servers = |servers: &[IpAddr]| {
            servers
                .iter()
                .all(|&ip| serves_family(ip) && !ip.is_unspecified() && !ip.is_multicast())
        };
        if !valid_servers(&fields.dns)
            || fields.split_dns.iter().any(|entry| {
                entry.servers.is_empty()
                    || entry.servers.len() > MAX_DNS_SERVERS_PER_EGRESS
                    || !valid_servers(&entry.servers)
            })
        {
            return Err(INVALID);
        }
        let mut keys = BTreeSet::from([fields.device_public_key.x25519_coordinate()]);
        let mut nodes = BTreeSet::new();
        for (index, peer) in fields.peers.iter().enumerate() {
            if peer.endpoints.is_empty()
                || validate_node_endpoints(&peer.endpoints).is_err()
                || peer
                    .hostname
                    .as_deref()
                    .is_some_and(|h| validate_node_hostname(h).is_err())
                || !keys.insert(peer.public_key.x25519_coordinate())
                || !nodes.insert(&peer.node_id)
                || (index == 0) == peer.allowed_ips.is_empty()
                || peer.allowed_ips.iter().any(|p| !serves_family(p.network()))
            {
                return Err(INVALID);
            }
        }
        Ok(Self(fields))
    }

    pub fn revision(&self) -> u64 {
        self.0.revision
    }
    pub fn device_id(&self) -> &DeviceId {
        &self.0.device_id
    }
    pub fn user_id(&self) -> &ClientId {
        &self.0.user_id
    }

    pub fn network_id(&self) -> &NetworkId {
        &self.0.network_id
    }
    pub fn device_public_key(&self) -> &DevicePublicKey {
        &self.0.device_public_key
    }
    pub fn addresses(&self) -> &[IpAddr] {
        &self.0.addresses
    }
    pub fn home_peer(&self) -> Result<(DevicePublicKey, SocketAddr), &'static str> {
        let peer = self.0.peers.first().ok_or("missing home entry")?;
        let endpoint = peer.endpoints.first().ok_or("missing home endpoint")?;
        Ok((peer.public_key.clone(), *endpoint))
    }

    pub fn fields(&self) -> &ProfileFields {
        &self.0
    }
}
