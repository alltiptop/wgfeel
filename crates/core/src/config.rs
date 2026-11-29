use crate::{
    DeviceId, DevicePublicKey, DomainError, MAX_DEVICES, MAX_NETWORKS, MAX_POLICY_RULES, NetworkId,
    NodeId,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const INTERNAL_NETWORK_IPV4: Ipv4Addr = Ipv4Addr::new(10, 203, 0, 0);
pub const INTERNAL_BROADCAST_IPV4: Ipv4Addr = Ipv4Addr::new(10, 203, 255, 255);
pub fn is_internal_broadcast_ipv4(address: IpAddr) -> bool {
    address == IpAddr::V4(INTERNAL_BROADCAST_IPV4)
}
pub const DNS_ZONE: &str = "feel.internal";
pub const DNS_IPV4: Ipv4Addr = Ipv4Addr::new(10, 203, 0, 1);
pub const DNS_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd77, 0x77, 0, 0, 0, 0, 0, 1);
pub fn is_dns_address(address: IpAddr) -> bool {
    address == IpAddr::V4(DNS_IPV4) || address == IpAddr::V6(DNS_IPV6)
}

/// Usable IPv4 device address for an authenticated pair's UDP carrier.
pub fn pair_transport_address(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
        && !matches!(
            ip,
            INTERNAL_NETWORK_IPV4 | INTERNAL_BROADCAST_IPV4 | DNS_IPV4
        )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Device {
    id: DeviceId,
    public_key: DevicePublicKey,
    /// Tunnel addresses assigned within this network.
    addresses: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    broadcast: Option<bool>,
    /// Entry node assigned to the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway: Option<NodeId>,
    /// Stable DNS label within the owner's network.
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
}
impl Device {
    pub fn new(
        id: DeviceId,
        public_key: DevicePublicKey,
        addresses: Vec<IpAddr>,
    ) -> Result<Self, DomainError> {
        if addresses.is_empty()
            || addresses.len() > 2
            || (addresses.len() == 2 && addresses[0].is_ipv4() == addresses[1].is_ipv4())
        {
            return Err(DomainError::InvalidAddressCount);
        }
        for address in &addresses {
            if is_dns_address(*address)
                || address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || match address {
                    IpAddr::V4(v4) => {
                        v4.is_broadcast()
                            || matches!(*v4, INTERNAL_NETWORK_IPV4 | INTERNAL_BROADCAST_IPV4)
                    }
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
                }
            {
                return Err(DomainError::InvalidAddress);
            }
        }
        Ok(Self {
            id,
            public_key,
            addresses,
            broadcast: None,
            gateway: None,
            hostname: None,
        })
    }
    pub fn id(&self) -> &DeviceId {
        &self.id
    }
    /// Worker sessions survive a change to the broadcast policy alone.
    pub fn same_worker_registration(&self, other: &Self) -> bool {
        let Self {
            id,
            public_key,
            addresses,
            gateway,
            hostname,
            broadcast: _,
        } = self;
        id == &other.id
            && public_key == &other.public_key
            && addresses == &other.addresses
            && gateway == &other.gateway
            && hostname == &other.hostname
    }
    pub fn broadcast(&self) -> Option<bool> {
        self.broadcast
    }
    pub fn with_broadcast(mut self, setting: Option<bool>) -> Self {
        self.broadcast = setting;
        self
    }
    pub fn internal_ipv4(&self) -> Option<Ipv4Addr> {
        self.addresses.iter().find_map(|address| match address {
            IpAddr::V4(ip) if crate::IpPrefix::internal_v4().contains(*address) => Some(*ip),
            _ => None,
        })
    }
    pub fn with_gateway(mut self, gateway: Option<NodeId>) -> Self {
        self.gateway = gateway;
        self
    }
    pub fn gateway(&self) -> Option<&NodeId> {
        self.gateway.as_ref()
    }
    /// A stable, single DNS label, unique within its owner's network.
    pub fn with_hostname(mut self, hostname: Option<String>) -> Result<Self, DomainError> {
        if let Some(name) = &hostname
            && (name.is_empty()
                || name.len() > 63
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || name.starts_with('-')
                || name.ends_with('-'))
        {
            return Err(DomainError::InvalidHostname);
        }
        self.hostname = hostname;
        Ok(self)
    }
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }
    pub fn public_key(&self) -> &DevicePublicKey {
        &self.public_key
    }
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Network {
    id: NetworkId,
    devices: Vec<Device>,
    // Once enabled, even an empty list keeps an older binary from loading
    // the network after its last pair is revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    device_pairs: Option<Vec<[DeviceId; 2]>>,
    #[serde(skip_serializing_if = "is_false")]
    private_lan: bool,
    #[serde(skip_serializing_if = "is_true")]
    broadcast: bool,
    #[serde(skip_serializing_if = "is_false")]
    suspended: bool,
}
fn is_true(value: &bool) -> bool {
    *value
}
fn is_false(value: &bool) -> bool {
    !*value
}
impl Network {
    pub fn new(id: NetworkId, devices: Vec<Device>) -> Result<Self, DomainError> {
        if devices.len() > MAX_DEVICES {
            return Err(DomainError::LimitExceeded);
        }
        let (mut ids, mut keys, mut addresses) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut hostnames = BTreeSet::new();
        for device in &devices {
            if let Some(hostname) = device.hostname()
                && !hostnames.insert(hostname)
            {
                return Err(DomainError::DuplicateHostname);
            }
            if !ids.insert(&device.id) {
                return Err(DomainError::DuplicateDeviceId);
            }
            if !keys.insert(device.public_key.x25519_coordinate()) {
                return Err(DomainError::DuplicateDeviceKey);
            }
            for address in &device.addresses {
                if !addresses.insert(address) {
                    return Err(DomainError::DuplicateDeviceAddress);
                }
            }
        }
        Ok(Self {
            id,
            devices,
            device_pairs: None,
            broadcast: true,
            private_lan: false,
            suspended: false,
        })
    }
    pub fn broadcast(&self) -> bool {
        self.broadcast
    }
    pub fn with_broadcast(mut self, enabled: bool) -> Self {
        self.broadcast = enabled;
        self
    }
    pub fn effective_broadcast(&self, device: &Device) -> bool {
        device.broadcast().unwrap_or(self.broadcast)
    }
    pub fn with_private_lan(mut self, enabled: bool) -> Self {
        self.private_lan = enabled;
        self
    }
    pub fn private_lan(&self) -> bool {
        self.private_lan
    }
    pub fn with_suspended(mut self, suspended: bool) -> Self {
        self.suspended = suspended;
        self
    }
    pub fn suspended(&self) -> bool {
        self.suspended
    }
    pub fn with_devices(&self, devices: Vec<Device>) -> Result<Self, DomainError> {
        let next = Self::new(self.id.clone(), devices)?
            .with_broadcast(self.broadcast)
            .with_private_lan(self.private_lan)
            .with_suspended(self.suspended);
        if let Some(pairs) = &self.device_pairs {
            let ids: BTreeSet<_> = next.devices.iter().map(Device::id).collect();
            let retained = pairs
                .iter()
                .filter(|pair| pair.iter().all(|id| ids.contains(id)))
                .cloned()
                .collect();
            return next.with_device_pairs(retained);
        }
        Ok(next)
    }
    /// The empty policy after a revocation still requires a capable reader.
    pub fn requires_device_pair_support(&self) -> bool {
        self.device_pairs.is_some()
    }

    pub fn device_pairs(&self) -> &[[DeviceId; 2]] {
        self.device_pairs.as_deref().unwrap_or_default()
    }
    pub fn with_device_pairs(mut self, mut pairs: Vec<[DeviceId; 2]>) -> Result<Self, DomainError> {
        if pairs.len() > self.devices.len() / 2 {
            return Err(DomainError::InvalidPolicyReference);
        }
        let eligible: BTreeSet<_> = self
            .devices
            .iter()
            .filter(|device| {
                device
                    .addresses()
                    .iter()
                    .any(|ip| matches!(ip, IpAddr::V4(v4) if pair_transport_address(*v4)))
            })
            .map(Device::id)
            .collect();
        let mut seen = BTreeSet::new();
        for pair in &mut pairs {
            pair.sort();
        }
        for device in pairs.iter().flatten() {
            if !eligible.contains(device) || !seen.insert(device) {
                return Err(DomainError::InvalidPolicyReference);
            }
        }
        pairs.sort();
        self.device_pairs = Some(pairs);
        Ok(self)
    }
    pub fn id(&self) -> &NetworkId {
        &self.id
    }
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, schemars::JsonSchema)]
pub struct Endpoint {
    pub(crate) network: NetworkId,
    pub(crate) device: DeviceId,
}
impl Endpoint {
    pub fn new(network: NetworkId, device: DeviceId) -> Self {
        Self { network, device }
    }
    pub fn network(&self) -> &NetworkId {
        &self.network
    }
    pub fn device(&self) -> &DeviceId {
        &self.device
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Deny,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Rule {
    source: Endpoint,
    destination: Endpoint,
    action: Action,
}
impl Rule {
    pub fn new(source: Endpoint, destination: Endpoint, action: Action) -> Self {
        Self {
            source,
            destination,
            action,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Grant {
    source: Endpoint,
    destination: Endpoint,
}
impl Grant {
    pub fn new(source: Endpoint, destination: Endpoint) -> Self {
        Self {
            source,
            destination,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Policy {
    global_rules: Vec<Rule>,
    local_rules: Vec<Rule>,
    grants: Vec<Grant>,
}
impl Policy {
    pub fn new(global_rules: Vec<Rule>, local_rules: Vec<Rule>, grants: Vec<Grant>) -> Self {
        Self {
            global_rules,
            local_rules,
            grants,
        }
    }

    /// Remove references to deleted registrations using the complete endpoint,
    /// since device IDs are scoped to their owner and may repeat across networks.
    pub(crate) fn retaining_endpoints(&self, networks: &[Network]) -> Self {
        let endpoints: BTreeSet<_> = networks
            .iter()
            .flat_map(|network| {
                network
                    .devices()
                    .iter()
                    .map(move |device| (network.id(), device.id()))
            })
            .collect();
        let exists =
            |endpoint: &Endpoint| endpoints.contains(&(endpoint.network(), endpoint.device()));
        let retain_rules = |rules: &[Rule]| {
            rules
                .iter()
                .filter(|rule| exists(&rule.source) && exists(&rule.destination))
                .cloned()
                .collect()
        };
        Self::new(
            retain_rules(&self.global_rules),
            retain_rules(&self.local_rules),
            self.grants
                .iter()
                .filter(|grant| exists(&grant.source) && exists(&grant.destination))
                .cloned()
                .collect(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub(crate) generation: u64,
    pub(crate) networks: Vec<Network>,
    pub(crate) policy: Policy,
    registrations: HashMap<Endpoint, (usize, usize)>,
    rules: HashMap<Endpoint, HashMap<Endpoint, Action>>,
}
impl Config {
    pub fn new(
        generation: u64,
        networks: Vec<Network>,
        policy: Policy,
    ) -> Result<Self, DomainError> {
        if generation == 0 {
            return Err(DomainError::InvalidGeneration);
        }
        if networks.len() > MAX_NETWORKS
            || networks.iter().map(|n| n.devices.len()).sum::<usize>() > MAX_DEVICES
            || policy
                .global_rules
                .len()
                .saturating_add(policy.local_rules.len())
                .saturating_add(policy.grants.len())
                > MAX_POLICY_RULES
        {
            return Err(DomainError::LimitExceeded);
        }
        let mut ids = BTreeSet::new();
        for network in &networks {
            if !ids.insert(&network.id) {
                return Err(DomainError::DuplicateNetworkId);
            }
        }
        let registrations = networks
            .iter()
            .enumerate()
            .flat_map(|(i, n)| {
                n.devices
                    .iter()
                    .enumerate()
                    .map(move |(j, d)| (Endpoint::new(n.id.clone(), d.id.clone()), (i, j)))
            })
            .collect();
        // Compile exact directional rules once. A deny always wins, regardless of wire order.
        let mut rules: HashMap<_, HashMap<_, _>> = HashMap::new();
        for g in &policy.grants {
            rules
                .entry(g.source.clone())
                .or_default()
                .insert(g.destination.clone(), Action::Allow);
        }
        for r in policy.local_rules.iter().chain(
            policy
                .global_rules
                .iter()
                .filter(|r| r.action == Action::Deny),
        ) {
            let action = rules
                .entry(r.source.clone())
                .or_default()
                .entry(r.destination.clone())
                .or_insert(r.action);
            if r.action == Action::Deny {
                *action = Action::Deny;
            }
        }
        let config = Self {
            registrations,
            rules,
            generation,
            networks,
            policy,
        };
        config.validate_policy()?;
        Ok(config)
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn with_networks(&self, networks: Vec<Network>) -> Result<Self, DomainError> {
        Self::new(self.generation, networks, self.policy.clone())
    }
    pub fn networks(&self) -> &[Network] {
        &self.networks
    }
    pub fn pair_permitted(&self, source: &Endpoint, destination: &Endpoint) -> bool {
        if source.network() != destination.network()
            || self.decision(source, destination) != Action::Allow
            || self.decision(destination, source) != Action::Allow
        {
            return false;
        }
        let (a, b) = if source.device() < destination.device() {
            (source.device(), destination.device())
        } else {
            (destination.device(), source.device())
        };
        self.endpoint_network(source).is_some_and(|network| {
            network
                .device_pairs()
                .binary_search_by(|[left, right]| (left, right).cmp(&(a, b)))
                .is_ok()
        })
    }
    /// Resolve an address in its authenticated source context. The result is a
    /// routing identity, not authorization: callers must still apply policy.
    /// Remote candidates come only from exact directional grants, and denies
    /// never make an otherwise ambiguous destination unambiguous.
    pub fn resolve_destination(
        &self,
        source: &Endpoint,
        destination: IpAddr,
    ) -> Result<Endpoint, crate::RouteError> {
        let source_network = self
            .endpoint_network(source)
            .ok_or(crate::RouteError::UnknownSource)?;
        if let Some(device) = source_network
            .devices
            .iter()
            .find(|device| device.addresses.contains(&destination))
        {
            return Ok(Endpoint::new(source.network.clone(), device.id.clone()));
        }
        let mut candidate = None;
        for grant in self
            .policy
            .grants
            .iter()
            .filter(|grant| grant.source == *source)
        {
            let target = self
                .networks
                .iter()
                .find(|network| network.id == grant.destination.network)
                .and_then(|network| {
                    network
                        .devices
                        .iter()
                        .find(|device| device.id == grant.destination.device)
                })
                .ok_or(crate::RouteError::UnknownDestination)?;
            if !target.addresses.contains(&destination) {
                continue;
            }
            if candidate.is_some_and(|existing| existing != &grant.destination) {
                return Err(crate::RouteError::AmbiguousDestination);
            }
            candidate = Some(&grant.destination);
        }
        candidate
            .cloned()
            .ok_or(crate::RouteError::UnknownDestination)
    }
    /// Cross-network native routes must be unambiguous, permitted and share the source home.
    pub fn granted_host_addresses<'a>(
        &'a self,
        source: &'a Endpoint,
    ) -> impl Iterator<Item = IpAddr> + 'a {
        let device = |ep: &Endpoint| {
            self.endpoint_network(ep)?
                .devices
                .iter()
                .find(|d| d.id() == ep.device())
        };
        let home = device(source).and_then(Device::gateway);
        self.policy
            .grants
            .iter()
            .filter(move |grant| grant.source == *source)
            .filter(move |grant| self.decision(source, &grant.destination) == Action::Allow)
            .filter_map(move |grant| {
                let target = device(&grant.destination)?;
                (home.is_some() && target.gateway() == home).then_some((&grant.destination, target))
            })
            .flat_map(move |(target, device)| {
                device
                    .addresses()
                    .iter()
                    .copied()
                    .filter(move |ip| self.resolve_destination(source, *ip).as_ref() == Ok(target))
            })
    }
    pub fn validate_successor(&self, candidate: &Self) -> Result<(), DomainError> {
        if candidate.generation <= self.generation {
            return Err(DomainError::GenerationNotIncreasing);
        }
        Ok(())
    }
    /// Builds the direct grant closure of the original assigned scope. Remote
    /// metadata never expands the gateway's scope or adds transitive grants.
    pub(crate) fn project_networks(&self, assigned: &[NetworkId]) -> Result<Self, DomainError> {
        let scope: BTreeSet<_> = assigned.iter().collect();
        let mut retained = scope.clone();
        let grants: Vec<_> = self
            .policy
            .grants
            .iter()
            .filter(|grant| {
                scope.contains(&grant.source.network) || scope.contains(&grant.destination.network)
            })
            .cloned()
            .collect();
        for grant in &grants {
            retained.insert(&grant.source.network);
            retained.insert(&grant.destination.network);
        }
        let retain_rule = |rule: &&Rule| {
            retained.contains(&rule.source.network) && retained.contains(&rule.destination.network)
        };
        let global_rules = self
            .policy
            .global_rules
            .iter()
            .filter(retain_rule)
            .cloned()
            .collect();
        let local_rules = self
            .policy
            .local_rules
            .iter()
            .filter(retain_rule)
            .cloned()
            .collect();
        let networks = self
            .networks
            .iter()
            .filter(|network| retained.contains(&network.id))
            .cloned()
            .map(|mut network| {
                if !scope.contains(&network.id) {
                    network.device_pairs = None;
                }
                network
            })
            .collect();
        Self::new(
            self.generation,
            networks,
            Policy::new(global_rules, local_rules, grants),
        )
    }
    pub(crate) fn registration(&self, endpoint: &Endpoint) -> Option<(&Network, &Device)> {
        let &(i, j) = self.registrations.get(endpoint)?;
        let net = &self.networks[i];
        Some((net, &net.devices[j]))
    }
    fn endpoint_network(&self, endpoint: &Endpoint) -> Option<&Network> {
        self.registration(endpoint).map(|(net, _)| net)
    }
    fn validate_policy(&self) -> Result<(), DomainError> {
        for rule in self
            .policy
            .global_rules
            .iter()
            .chain(&self.policy.local_rules)
        {
            if self.endpoint_network(&rule.source).is_none()
                || self.endpoint_network(&rule.destination).is_none()
            {
                return Err(DomainError::InvalidPolicyReference);
            }
        }
        if self
            .policy
            .local_rules
            .iter()
            .any(|r| r.source.network != r.destination.network)
        {
            return Err(DomainError::CrossNetworkLocalRule);
        }
        for grant in &self.policy.grants {
            let source = self
                .endpoint_network(&grant.source)
                .ok_or(DomainError::InvalidPolicyReference)?;
            let destination = self
                .endpoint_network(&grant.destination)
                .ok_or(DomainError::InvalidPolicyReference)?;
            if source.id == destination.id {
                return Err(DomainError::InvalidGrant);
            }
            let addresses: BTreeSet<_> = source.devices.iter().flat_map(|d| &d.addresses).collect();
            if destination
                .devices
                .iter()
                .flat_map(|d| &d.addresses)
                .any(|a| addresses.contains(a))
            {
                return Err(DomainError::AmbiguousGrant);
            }
        }
        Ok(())
    }
    /// Configuration-level authorization only. Packet authentication and filtering
    /// must establish these identities and enforce IP/protocol/port rules later.
    pub fn decision(&self, source: &Endpoint, destination: &Endpoint) -> Action {
        let Some(network) = self.endpoint_network(source) else {
            return Action::Deny;
        };
        if network.suspended()
            || self
                .endpoint_network(destination)
                .is_none_or(Network::suspended)
        {
            return Action::Deny;
        }
        self.rules
            .get(source)
            .and_then(|rules| rules.get(destination))
            .copied()
            .unwrap_or_else(|| {
                if source.network == destination.network && network.private_lan() {
                    Action::Allow
                } else {
                    Action::Deny
                }
            })
    }
}
