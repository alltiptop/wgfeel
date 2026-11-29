//! Explicit private material boundary. Public configuration never serializes it.
use crate::{
    DiskSecret, EgressKeys, StoreError,
    egresses::{EgressSecrets, WriteEgressSecrets},
};
use aws_lc_rs::agreement::{PrivateKey, X25519};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet};
use wgfeel_core::{
    ClientId, DeviceId, DeviceLookupError, MAX_DEVICES, MAX_GATEWAYS, MAX_NETWORKS,
    ManagementDocument, NetworkId, NodeId, TenantPrivateKey,
};
const MAX_TENANTS: usize = MAX_GATEWAYS * MAX_NETWORKS;
#[derive(Debug)]
pub struct ManagementSecrets {
    egresses: EgressSecrets,
    tenants: Vec<(NodeId, NetworkId, TenantPrivateKey)>,
}
impl Default for ManagementSecrets {
    fn default() -> Self {
        Self {
            egresses: EgressSecrets::default(),
            tenants: Vec::with_capacity(MAX_TENANTS),
        }
    }
}
impl ManagementSecrets {
    pub fn tenant(&self, node: &NodeId, network: &NetworkId) -> Option<&TenantPrivateKey> {
        self.tenants
            .iter()
            .find(|(n, t, _)| n == node && t == network)
            .map(|(_, _, key)| key)
    }
    pub fn insert_tenant(
        &mut self,
        node: NodeId,
        network: NetworkId,
        key: TenantPrivateKey,
    ) -> Result<(), StoreError> {
        if self.tenants.len() == MAX_TENANTS || self.tenant(&node, &network).is_some() {
            return Err(StoreError::InvalidState);
        }
        self.tenants.push((node, network, key));
        Ok(())
    }
    pub(crate) fn select_egress_keys(
        &self,
        projection: &wgfeel_core::GatewayProjection,
    ) -> Result<crate::LocalEgressSecrets, StoreError> {
        self.egresses.select(projection.owned_egresses())
    }
    pub fn replace_egress(
        &mut self,
        id: &wgfeel_core::EgressId,
        keys: EgressKeys,
    ) -> Result<bool, wgfeel_core::DomainError> {
        self.egresses.replace(id, keys)
    }
    pub fn insert_egress(
        &mut self,
        id: wgfeel_core::EgressId,
        keys: EgressKeys,
    ) -> Result<(), wgfeel_core::DomainError> {
        self.egresses.insert(id, keys)
    }
    pub fn copy_owned(&self) -> Result<Self, StoreError> {
        let mut result = Self {
            egresses: self
                .egresses
                .copy_owned()
                .map_err(StoreError::InvalidConfig)?,
            ..Self::default()
        };
        for (node, network, key) in &self.tenants {
            result.insert_tenant(
                node.clone(),
                network.clone(),
                TenantPrivateKey::new(*key.expose_bytes()).map_err(StoreError::InvalidConfig)?,
            )?;
        }
        Ok(result)
    }
    pub fn retain_document(&mut self, document: &ManagementDocument) {
        self.egresses.retain(document.routing().egresses());
        self.tenants.retain(|(node, network, _)| {
            document.routing().assignments().iter().any(|entry| {
                entry.recipient() == node
                    && entry
                        .tenants()
                        .iter()
                        .any(|tenant| tenant.network() == network)
            })
        });
    }
    pub(crate) fn validate(&self, document: &ManagementDocument) -> Result<(), StoreError> {
        self.egresses.validate(document.routing().egresses())?;
        if self.tenants.iter().any(|(node, network, _)| {
            !document.routing().assignments().iter().any(|entry| {
                entry.recipient() == node
                    && entry
                        .tenants()
                        .iter()
                        .any(|tenant| tenant.network() == network)
            })
        }) {
            return Err(StoreError::InvalidState);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDevice {
    client: ClientId,
    device: DeviceId,
    private_key: DiskSecret,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantEntry {
    node: String,
    network: String,
    private_key: DiskSecret,
}
struct LegacyDevices(BTreeMap<(ClientId, DeviceId), [u8; 32]>);
impl<'de> Deserialize<'de> for LegacyDevices {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = LegacyDevices;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("legacy device records")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut keys = BTreeMap::new();
                while let Some(entry) = seq.next_element::<LegacyDevice>()? {
                    if keys.len() == MAX_DEVICES || *entry.private_key.0 == [0; 32] {
                        return Err(serde::de::Error::custom("invalid legacy device record"));
                    }
                    // A catalog entry could lose or replace its route while its
                    // old scalar remained stored. Record the actual public key too.
                    let public =
                        PrivateKey::from_private_key(&X25519, entry.private_key.0.as_ref())
                            .map_err(|_| serde::de::Error::custom("invalid legacy device key"))?
                            .compute_public_key()
                            .map_err(|_| serde::de::Error::custom("invalid legacy device key"))?;
                    let coordinate = public
                        .as_ref()
                        .try_into()
                        .map_err(|_| serde::de::Error::custom("invalid public key length"))?;
                    if keys
                        .insert((entry.client, entry.device), coordinate)
                        .is_some()
                    {
                        return Err(serde::de::Error::custom("duplicate legacy device record"));
                    }
                }
                Ok(LegacyDevices(keys))
            }
        }
        de.deserialize_seq(Visitor)
    }
}
// Reserve space before reading tenant secrets to avoid reallocating their bytes.
struct Tenants(ManagementSecrets);
impl<'de> Deserialize<'de> for Tenants {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Tenants;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded private gateway keys")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut result = ManagementSecrets::default();
                while let Some(entry) = seq.next_element::<TenantEntry>()? {
                    let node = NodeId::new(&entry.node).map_err(serde::de::Error::custom)?;
                    let network =
                        NetworkId::new(&entry.network).map_err(serde::de::Error::custom)?;
                    let key = TenantPrivateKey::new(*entry.private_key.0)
                        .map_err(serde::de::Error::custom)?;
                    result
                        .insert_tenant(node, network, key)
                        .map_err(serde::de::Error::custom)?;
                }
                Ok(Tenants(result))
            }
        }
        de.deserialize_seq(Visitor)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadSecrets<'a> {
    #[serde(default, borrow, deserialize_with = "crate::management::present")]
    devices: Option<&'a RawValue>,
    tenants: Tenants,
    #[serde(default)]
    egresses: EgressSecrets,
}

impl ReadSecrets<'_> {
    pub(crate) fn into_management(
        self,
        document: &ManagementDocument,
        legacy: bool,
        history: &mut BTreeSet<[u8; 32]>,
    ) -> Result<ManagementSecrets, StoreError> {
        match (legacy, self.devices) {
            (true, Some(raw)) => {
                let records: LegacyDevices =
                    serde_json::from_str(raw.get()).map_err(|_| StoreError::InvalidState)?;
                for ((client, device), public) in records.0 {
                    match document.select_device(&client, &device, None) {
                        Ok(selected) => {
                            history.insert(selected.registration.public_key().x25519_coordinate());
                        }
                        Err(DeviceLookupError::UnassignedDevice) => (),
                        Err(_) => return Err(StoreError::InvalidState),
                    }
                    history.insert(public);
                }
            }
            (false, None) => (),
            _ => return Err(StoreError::InvalidState),
        }
        Ok(ManagementSecrets {
            tenants: self.tenants.0.tenants,
            egresses: self.egresses,
        })
    }
}
pub(crate) struct WriteSecrets<'a>(pub &'a ManagementSecrets);
impl Serialize for WriteSecrets<'_> {
    fn serialize<S: serde::Serializer>(&self, se: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Tenant<'a> {
            node: &'a NodeId,
            network: &'a NetworkId,
            private_key: &'a [u8; 32],
        }
        #[derive(Serialize)]
        struct Wire<'a> {
            tenants: Vec<Tenant<'a>>,
            egresses: WriteEgressSecrets<'a>,
        }
        Wire {
            egresses: WriteEgressSecrets(&self.0.egresses),
            tenants: self
                .0
                .tenants
                .iter()
                .map(|(node, network, key)| Tenant {
                    node,
                    network,
                    private_key: key.expose_bytes(),
                })
                .collect(),
        }
        .serialize(se)
    }
}
