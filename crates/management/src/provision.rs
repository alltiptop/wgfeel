use super::{
    AddDevice, ApiError, ProfileParameters, generated_id,
    profile::{ProfileFields, ProfilePeer, SplitDns},
    registration_public_key, storage_error,
};
use aws_lc_rs::{
    agreement::{PrivateKey, X25519},
    encoding::{AsBigEndian, Curve25519SeedBin},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use wgfeel_core::*;
use wgfeel_store::{ManagementSecrets, StoredManagement};
use zeroize::Zeroizing;

fn tenant_key() -> Result<(Zeroizing<[u8; 32]>, DevicePublicKey), ApiError> {
    let key = PrivateKey::generate(&X25519).map_err(|_| ApiError(503, "key_generation_failed"))?;
    let public = key
        .compute_public_key()
        .map_err(|_| ApiError(503, "key_generation_failed"))?;
    let bytes: Curve25519SeedBin<'_> = key
        .as_be_bytes()
        .map_err(|_| ApiError(503, "key_generation_failed"))?;
    Ok((
        Zeroizing::new(
            bytes
                .as_ref()
                .try_into()
                .map_err(|_| ApiError(503, "key_generation_failed"))?,
        ),
        DevicePublicKey::new(
            public
                .as_ref()
                .try_into()
                .map_err(|_| ApiError(503, "key_generation_failed"))?,
        )?,
    ))
}
pub(super) fn derive(key: &[u8; 32]) -> Result<DevicePublicKey, ApiError> {
    let public = PrivateKey::from_private_key(&X25519, key)
        .map_err(|_| ApiError(503, "invalid_private_material"))?
        .compute_public_key()
        .map_err(|_| ApiError(503, "invalid_private_material"))?;
    Ok(DevicePublicKey::new(
        public
            .as_ref()
            .try_into()
            .map_err(|_| ApiError(503, "invalid_private_material"))?,
    )?)
}
fn eligible<'a>(
    document: &'a ManagementDocument,
    network: &NetworkId,
) -> impl Iterator<Item = (&'a GatewayAssignment, &'a DevicePublicKey)> {
    document
        .routing()
        .assignments()
        .iter()
        .filter(|node| node.traffic().accepts_devices() && node.endpoint().is_some())
        .filter_map(move |node| {
            node.tenants()
                .iter()
                .find(|tenant| tenant.network() == network)
                .map(|tenant| (node, tenant.public_key()))
        })
}
pub(super) fn device(
    state: &StoredManagement,
    user: &str,
    value: AddDevice,
) -> Result<(ManagementChange, String), ApiError> {
    let document = state.document();
    let client = ClientId::new(user)?;
    let owner = document
        .clients()
        .iter()
        .find(|owner| owner.id() == &client)
        .ok_or(ApiError(404, "not_found"))?;
    let id = generated_id(None)?;
    let device_id = DeviceId::new(&id)?;
    if owner
        .devices()
        .iter()
        .any(|device| device.id() == &device_id)
    {
        return Err(ApiError(409, "already_exists"));
    }
    let network = owner.network();
    let registrations = document
        .routing()
        .config()
        .networks()
        .iter()
        .find(|entry| entry.id() == network)
        .ok_or(ApiError(422, "invalid_change"))?;
    let mut gateways = eligible(document, network).map(|(node, _)| node);
    let gateway = if let Some(id) = value.gateway {
        let id = NodeId::new(&id)?;
        Some(
            gateways
                .find(|node| node.recipient() == &id)
                .ok_or(ApiError(422, "gateway_not_assigned"))?
                .recipient()
                .clone(),
        )
    } else {
        gateways
            .min_by_key(|node| {
                document
                    .routing()
                    .config()
                    .networks()
                    .iter()
                    .flat_map(|network| network.devices())
                    .filter(|device| device.gateway() == Some(node.recipient()))
                    .count()
            })
            .map(|node| node.recipient().clone())
    };
    let bytes =
        super::decode_key(&value.public_key).map_err(|_| ApiError(422, "invalid_public_key"))?;
    let public =
        registration_public_key(*bytes).map_err(|_| ApiError(422, "invalid_public_key"))?;
    if registrations
        .devices()
        .iter()
        .any(|device| device.public_key().x25519_coordinate() == *public.as_bytes())
        || server_key_reserved(state, &public)?
    {
        return Err(ApiError(422, "invalid_public_key"));
    }
    let addresses = if value.addresses.is_empty() {
        (2..=MAX_DEVICES as u16 + 2)
            .find_map(|host| {
                let addresses = vec![
                    IpAddr::V4(Ipv4Addr::new(10, 203, (host >> 8) as u8, host as u8)),
                    IpAddr::V6(Ipv6Addr::new(0xfd77, 0x77, 0, 0, 0, 0, 0, host)),
                ];
                (!registrations
                    .devices()
                    .iter()
                    .any(|device| device.addresses().iter().any(|ip| addresses.contains(ip))))
                .then_some(addresses)
            })
            .ok_or(ApiError(422, "address_pool_exhausted"))?
    } else {
        value.addresses
    };
    let hostname = hostname(&value.name, registrations)?;
    let device = Device::new(device_id, public, addresses)?
        .with_gateway(gateway)
        .with_broadcast(value.broadcast)
        .with_hostname(Some(hostname))?;
    Ok((
        ManagementChange::AddDevice {
            client,
            network: network.clone(),
            device,
            metadata: DeviceMetadata::new(Some(value.name), value.description)?,
        },
        id,
    ))
}

// Legacy snapshots may contain alternate encodings. Compare the actual
// X25519 coordinate while preserving isolation between independent networks.
pub(super) fn server_key_reserved(
    state: &StoredManagement,
    public: &DevicePublicKey,
) -> Result<bool, ApiError> {
    let coordinate = public.x25519_coordinate();
    let matches = |other: &DevicePublicKey| other.x25519_coordinate() == coordinate;
    let routing = state.document().routing();
    Ok(state.was_server_device_key(public)
        || routing
            .assignments()
            .iter()
            .chain(state.retired_gateways())
            .any(|node| {
                node.transport_public_keys().into_iter().any(matches)
                    || node
                        .tenants()
                        .iter()
                        .any(|tenant| matches(tenant.public_key()))
            })
        || state
            .api()
            .is_some_and(|api| matches(api.admin_public_key()))
        || matches(&derive(state.node_keys().service().expose_bytes())?)
        || matches(&derive(state.node_keys().gateway().expose_bytes())?))
}

fn hostname(name: &str, network: &Network) -> Result<String, ApiError> {
    let label: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let base = label.trim_matches('-');
    let base = if base.is_empty() { "device" } else { base };
    for index in 1..=MAX_DEVICES + 1 {
        let name = if index == 1 {
            base.to_owned()
        } else {
            format!("{base}-{index}")
        };
        if !network
            .devices()
            .iter()
            .any(|d| d.hostname() == Some(name.as_str()))
        {
            return Ok(name);
        }
    }
    Err(ApiError(422, "hostname_pool_exhausted"))
}

pub(super) fn apply_change(
    document: &ManagementDocument,
    revision: u64,
    change: &ManagementChange,
    secrets: &mut ManagementSecrets,
) -> Result<ManagementDocument, ApiError> {
    let next = document.apply_change_with_scope(revision, change, |routing, policy| {
        reconcile(routing, policy, change, secrets)
    })?;
    secrets.retain_document(&next);
    Ok(next)
}
fn reconcile(
    routing: ManagementConfig,
    policy: &EgressPolicy,
    change: &ManagementChange,
    secrets: &mut ManagementSecrets,
) -> Result<ManagementConfig, ApiError> {
    let mut networks = routing.config().networks().to_vec();
    if let ManagementChange::AddClient { network, .. } = change {
        for entry in &mut networks {
            if entry.id() == network {
                *entry = entry.clone().with_private_lan(true);
            }
        }
    }
    let mut assignments = routing.assignments().to_vec();
    for node in &mut assignments {
        if !node.auto_networks() {
            continue;
        }
        let scope: Vec<_> = networks
            .iter()
            .filter(|network| {
                node.traffic().carries_user_traffic()
                    && (network.private_lan()
                        || policy.users.iter().any(|u| {
                            u.network == *network.id()
                                && u.egresses.iter().any(|grant| {
                                    policy.profile(&grant.egress_id).is_some_and(|p| {
                                        p.node.as_ref().or(p.pending_node.as_ref())
                                            == Some(node.recipient())
                                    })
                                })
                        }))
            })
            .map(|network| network.id().clone())
            .collect();
        let mut tenants = Vec::with_capacity(scope.len());
        for network in &scope {
            if !node.traffic().accepts_devices() {
                continue;
            }
            let public = if let Some(key) = secrets.tenant(node.recipient(), network) {
                derive(key.expose_bytes())?
            } else {
                let (key, public) = tenant_key()?;
                secrets
                    .insert_tenant(
                        node.recipient().clone(),
                        network.clone(),
                        TenantPrivateKey::new(*key)?,
                    )
                    .map_err(storage_error)?;
                public
            };
            tenants.push(TenantKeyAssignment::new(network.clone(), public));
        }
        *node = node.with_scope(scope, tenants)?;
    }
    // Removing a home Gateway updates public profile parameters. Clients must
    // import that changed endpoint/key; mesh transit failover is independent.
    for network in &mut networks {
        let devices = network
            .devices()
            .iter()
            .map(|device| {
                if device.gateway().is_some_and(|id| {
                    !assignments
                        .iter()
                        .any(|node| node.recipient() == id && node.traffic().accepts_devices())
                }) {
                    let replacement = assignments.iter().find(|node| {
                        node.traffic().accepts_devices()
                            && node.endpoint().is_some()
                            && node
                                .tenants()
                                .iter()
                                .any(|tenant| tenant.network() == network.id())
                    });
                    if let Some(node) = replacement {
                        return device.clone().with_gateway(Some(node.recipient().clone()));
                    }
                }
                device.clone()
            })
            .collect();
        *network = network.with_devices(devices)?;
    }
    Ok(ManagementConfig::new(
        routing.management_id().clone(),
        routing.config().with_networks(networks)?,
        assignments,
    )?)
}

pub(super) fn profile_parameters(
    document: &ManagementDocument,
    user: &str,
    device: &str,
) -> Result<ProfileParameters, ApiError> {
    let selected = document
        .select_device(&ClientId::new(user)?, &DeviceId::new(device)?, None)
        .map_err(|error| match error {
            DeviceLookupError::UnknownDevice | DeviceLookupError::InvalidNetwork => {
                ApiError(404, "not_found")
            }
            DeviceLookupError::UnassignedDevice => ApiError(409, "device_unassigned"),
            DeviceLookupError::AmbiguousNetwork => ApiError(500, "invalid_user_context"),
        })?;
    let home = selected
        .registration
        .gateway()
        .ok_or(ApiError(409, "gateway_required"))?;
    let gateways = || eligible(document, selected.network.id());
    let (gateway, public) = gateways()
        .find(|(node, _)| node.recipient() == home)
        .ok_or(ApiError(409, "gateway_unavailable"))?;
    let routing = document.routing();
    let policy = routing.egress_policy();
    let addresses = selected.registration.addresses();
    let families = |ip: IpAddr| addresses.iter().any(|a| a.is_ipv4() == ip.is_ipv4());
    let internal_dns = if addresses.iter().any(IpAddr::is_ipv4) {
        IpAddr::V4(DNS_IPV4)
    } else {
        IpAddr::V6(DNS_IPV6)
    };
    let mut dns = Vec::new();
    let mut zones = BTreeMap::new();
    let mut external = BTreeSet::new();
    if let Some(grants) = policy
        .users
        .iter()
        .find(|u| &u.user == selected.client.id())
    {
        for grant in &grants.egresses {
            external.extend(
                grant
                    .routes
                    .iter()
                    .copied()
                    .filter(|route| families(route.network())),
            );
            let servers =
                policy.dns_servers(grants, grant, routing.config(), Some(selected.registration));
            match &grant.dns {
                EgressDnsSelection::Default {} => dns = servers,
                EgressDnsSelection::Zones {
                    zones: selected_zones,
                } => {
                    for zone in selected_zones {
                        zones.insert(
                            zone.as_str(),
                            SplitDns {
                                zone: zone.clone(),
                                servers: servers.clone(),
                            },
                        );
                    }
                }
                EgressDnsSelection::None {} => (),
            }
        }
    }
    let source = Endpoint::new(selected.network.id().clone(), selected.device.id().clone());
    let custom: BTreeSet<_> = selected
        .network
        .devices()
        .iter()
        .flat_map(Device::addresses)
        .copied()
        .chain(routing.config().granted_host_addresses(&source))
        .filter(|address| families(*address))
        .map(IpPrefix::host)
        .filter(|p| !p.internal())
        .collect();
    let mut emitted = BTreeSet::new();
    let allowed = [IpPrefix::internal_v4(), IpPrefix::internal_v6()]
        .into_iter()
        .filter(|p| families(p.network()))
        .chain(custom)
        .chain(external)
        .filter(|p| emitted.insert(*p))
        .collect();
    let peer = |node: &GatewayAssignment, public: &DevicePublicKey, allowed_ips| ProfilePeer {
        node_id: node.recipient().clone(),
        hostname: node.hostname().map(str::to_owned),
        public_key: public.clone(),
        endpoints: node.endpoints().to_vec(),
        allowed_ips,
    };
    let peers = std::iter::once(peer(gateway, public, allowed))
        .chain(
            gateways()
                .filter(|(node, _)| node.recipient() != home)
                .map(|(node, public)| peer(node, public, vec![])),
        )
        .collect();
    Ok(ProfileParameters(ProfileFields {
        revision: routing.generation(),
        user_id: selected.client.id().clone(),
        network_id: selected.network.id().clone(),
        device_id: selected.device.id().clone(),
        device_public_key: registration_public_key(*selected.registration.public_key().as_bytes())?,
        addresses: addresses.to_vec(),
        hostname: selected.registration.hostname().map(str::to_owned),
        mtu: 1280,
        dns,
        internal_dns,
        split_dns: zones.into_values().collect(),
        peers,
    }))
}

#[cfg(test)]
mod dns_names {
    use super::*;
    #[test]
    fn labels_are_stable_safe_and_unique_only_within_the_owner() {
        let empty = Network::new(NetworkId::new("user").unwrap(), vec![]).unwrap();
        assert_eq!(
            hostname("My Laptop", &empty).map_err(|e| e.1).unwrap(),
            "my-laptop"
        );
        assert_eq!(
            hostname("\u{e9}", &empty).map_err(|e| e.1).unwrap(),
            "device"
        );
        let device = Device::new(
            DeviceId::new("one").unwrap(),
            DevicePublicKey::new([3; 32]).unwrap(),
            vec!["10.203.0.2".parse().unwrap()],
        )
        .unwrap()
        .with_hostname(Some("pc".into()))
        .unwrap();
        let occupied = empty.with_devices(vec![device]).unwrap();
        assert_eq!(hostname("PC", &occupied).map_err(|e| e.1).unwrap(), "pc-2");
        assert_eq!(hostname("PC", &empty).map_err(|e| e.1).unwrap(), "pc");
    }
}
