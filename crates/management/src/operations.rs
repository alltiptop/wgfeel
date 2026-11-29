use super::{
    ApiError, ManagementService, generated_id, models::*, openapi::CredentialPayload, provision,
    storage_error,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use wgfeel_core::*;
use wgfeel_store::{ManagementSecrets, StoredManagement};

pub(super) struct Context<'a> {
    pub service: &'a mut ManagementService,
    pub state: &'a StoredManagement,
    pub revision: u64,
    pub status: Option<u16>,
}

impl<'a> Context<'a> {
    pub fn list_users(&self) -> Result<Users<'a>, ApiError> {
        let document = self.state.document();
        Ok(Users {
            users: document
                .clients()
                .iter()
                .map(|user| user_view(self.state, user))
                .collect::<Result<_, _>>()?,
        })
    }
    pub fn get_user(&self, user: &str) -> Result<User<'a>, ApiError> {
        user_view(self.state, self.user(user)?)
    }
    pub(super) fn user(&self, id: &str) -> Result<&'a Client, ApiError> {
        self.state
            .document()
            .clients()
            .iter()
            .find(|user| user.id().as_str() == id)
            .ok_or(ApiError(404, "not_found"))
    }
    pub fn list_devices(&self, user: &str) -> Result<Devices<'a>, ApiError> {
        let client = self.user(user)?;
        Ok(Devices {
            devices: device_views(client, user_network(self.state.document(), client)?),
        })
    }
    pub fn get_device(&self, user: &str, device: &str) -> Result<DeviceView<'a>, ApiError> {
        let client = self.user(user)?;
        let catalog = client
            .devices()
            .iter()
            .find(|d| d.id().as_str() == device)
            .ok_or(ApiError(404, "not_found"))?;
        Ok(device_view(
            catalog,
            user_network(self.state.document(), client)?,
        ))
    }
    pub fn list_gateways(&self) -> Result<Gateways<'a>, ApiError> {
        let document = self.state.document();
        Ok(Gateways {
            gateways: document
                .routing()
                .assignments()
                .iter()
                .map(|gateway| gateway_view(document, gateway))
                .collect(),
        })
    }
    pub fn get_gateway(&self, gateway: &str) -> Result<Gateway<'a>, ApiError> {
        let document = self.state.document();
        let node = document
            .routing()
            .assignments()
            .iter()
            .find(|entry| entry.recipient().as_str() == gateway)
            .ok_or(ApiError(404, "not_found"))?;
        Ok(gateway_view(document, node))
    }
    pub fn get_identity(&self) -> Result<Identity<'a>, ApiError> {
        let public = aws_lc_rs::agreement::PrivateKey::from_private_key(
            &aws_lc_rs::agreement::X25519,
            self.state.service_private_key().expose_bytes(),
        )
        .map_err(|_| ApiError(503, "identity_unavailable"))?
        .compute_public_key()
        .map_err(|_| ApiError(503, "identity_unavailable"))?;
        Ok(Identity {
            management_id: self.state.document().routing().management_id(),
            public_key: STANDARD.encode(public.as_ref()),
        })
    }
    pub fn get_distribution(&self) -> Result<Distribution<'a>, ApiError> {
        let gateways = self
            .state
            .document()
            .routing()
            .assignments()
            .iter()
            .chain(self.state.retired_gateways())
            .map(|node| {
                let ack = self
                    .service
                    .delivered
                    .get(node.recipient())
                    .filter(|a| &a.key == node.service_public_key());
                let acknowledged = ack.and_then(|a| a.revision);
                GatewayDelivery {
                    id: node.recipient(),
                    desired: self.revision,
                    acknowledged,
                    device_pairs_supported: ack.map(|a| a.device_pairs),
                    status: if node.endpoint().is_none() {
                        DeliveryStatus::Unconfigured
                    } else if acknowledged == Some(self.revision) {
                        DeliveryStatus::Applied
                    } else {
                        DeliveryStatus::Pending
                    },
                }
            })
            .collect();
        Ok(Distribution {
            generation: self.revision,
            gateways,
        })
    }

    pub fn issue_invitation(
        &mut self,
        input: InvitationOptions,
    ) -> Result<CredentialPayload<IssuedInvitation>, ApiError> {
        self.service
            .issue_invitation(self.state, input)
            .map(CredentialPayload)
    }
    pub fn rotate_token(&mut self) -> Result<CredentialPayload<RotatedToken>, ApiError> {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(bytes.as_mut_slice())
            .map_err(|_| ApiError(503, "randomness_unavailable"))?;
        let credential =
            AdminCredential::new(*bytes).map_err(|_| ApiError(503, "randomness_unavailable"))?;
        let token = zeroize::Zeroizing::new(STANDARD.encode(credential.expose_bytes()));
        self.service
            .store
            .rotate_admin_credential(&credential)
            .map_err(storage_error)?;
        Ok(CredentialPayload(RotatedToken { token }))
    }
    pub fn create_user(&mut self, input: AddUser) -> Result<ChangeReceipt, ApiError> {
        self.change(|_, _| {
            let id = generated_id(None)?;
            Ok((
                ManagementChange::AddClient {
                    client: ClientId::new(&id)?,
                    network: NetworkId::new(&id)?,
                    broadcast: input.broadcast,
                    name: input.name,
                },
                id,
            ))
        })
    }
    pub fn get_user_broadcast(&self, user: &str) -> Result<UserBroadcast, ApiError> {
        Ok(UserBroadcast {
            broadcast: user_network(self.state.document(), self.user(user)?)?.broadcast(),
        })
    }
    pub fn set_user_broadcast(
        &mut self,
        user: &str,
        input: UserBroadcast,
    ) -> Result<UserBroadcast, ApiError> {
        let client = self.user(user)?;
        let (_, next) = self.change_document(|_, _| {
            Ok((
                ManagementChange::SetClientBroadcast {
                    client: client.id().clone(),
                    broadcast: input.broadcast,
                },
                user.into(),
            ))
        })?;
        Ok(UserBroadcast {
            broadcast: user_network(&next, client)?.broadcast(),
        })
    }
    pub fn list_device_pairs(&self, user: &str) -> Result<DevicePairs<'a>, ApiError> {
        let network = user_network(self.state.document(), self.user(user)?)?;
        Ok(DevicePairs {
            pairs: network.device_pairs(),
        })
    }

    pub fn enable_device_pair(
        &mut self,
        user: &str,
        first: &str,
        second: &str,
        _: EmptyObject,
    ) -> Result<ChangeReceipt, ApiError> {
        self.set_device_pair(user, first, second, true)
    }

    pub fn remove_device_pair(
        &mut self,
        user: &str,
        first: &str,
        second: &str,
    ) -> Result<ChangeReceipt, ApiError> {
        self.set_device_pair(user, first, second, false)
    }

    fn set_device_pair(
        &mut self,
        user: &str,
        first: &str,
        second: &str,
        enabled: bool,
    ) -> Result<ChangeReceipt, ApiError> {
        let client = self.user(user)?;
        let network = user_network(self.state.document(), client)?;
        let mut pair = [DeviceId::new(first)?, DeviceId::new(second)?];
        pair.sort();
        if enabled {
            for id in &pair {
                if !client.devices().iter().any(|d| d.id() == id) {
                    return Err(ApiError(404, "not_found"));
                }
                let registration = network
                    .devices()
                    .iter()
                    .find(|d| d.id() == id)
                    .ok_or(ApiError(409, "device_unassigned"))?;
                if provision::server_key_reserved(self.state, registration.public_key())? {
                    return Err(ApiError(409, "device_pair_requires_external_key"));
                }
            }
            // A projection carries pair policy to every traffic participant in
            // this network. Establish support before sending its first revision.
            if network.device_pairs().binary_search(&pair).is_err()
                && !self.network_supports_pairs(network.id())
            {
                return Err(ApiError(409, "device_pair_capability_pending"));
            }
        }
        let [first, second] = pair;
        self.change(|_, _| {
            Ok((
                ManagementChange::SetDevicePair {
                    client: client.id().clone(),
                    first,
                    second,
                    enabled,
                },
                user.to_owned(),
            ))
        })
    }
    fn network_supports_pairs(&self, network: &NetworkId) -> bool {
        self.state
            .document()
            .routing()
            .assignments()
            .iter()
            .filter(|node| {
                node.traffic().carries_user_traffic() && node.networks().contains(network)
            })
            .all(|node| {
                self.service
                    .delivered
                    .get(node.recipient())
                    .is_some_and(|ack| {
                        ack.device_pairs
                            && ack.revision == Some(self.revision)
                            && &ack.key == node.service_public_key()
                    })
            })
    }

    pub fn get_device_broadcast(
        &self,
        user: &str,
        device: &str,
    ) -> Result<DeviceBroadcast, ApiError> {
        self.get_device(user, device)?
            .registration
            .ok_or(ApiError(409, "device_unassigned"))
    }
    pub fn set_device_broadcast(
        &mut self,
        user: &str,
        device: &str,
        input: SetDeviceBroadcast,
    ) -> Result<DeviceBroadcast, ApiError> {
        let client = self.user(user)?;
        let catalog = client
            .devices()
            .iter()
            .find(|d| d.id().as_str() == device)
            .ok_or(ApiError(404, "not_found"))?;
        let (_, next) = self.change_document(|_, _| {
            Ok((
                ManagementChange::SetDeviceBroadcast {
                    client: client.id().clone(),
                    device: catalog.id().clone(),
                    broadcast: input.broadcast,
                },
                device.into(),
            ))
        })?;
        device_view(catalog, user_network(&next, client)?)
            .registration
            .ok_or(ApiError(409, "device_unassigned"))
    }
    pub fn delete_user(&mut self, user: &str) -> Result<ChangeReceipt, ApiError> {
        let receipt = self.change(|_, _| {
            Ok((
                ManagementChange::RemoveClient {
                    client: ClientId::new(user)?,
                },
                user.into(),
            ))
        });
        self.retire_device_invitations(user, receipt)
    }
    pub fn suspend_user(&mut self, user: &str, _: EmptyObject) -> Result<ChangeReceipt, ApiError> {
        let receipt = self.set_suspended(user, true);
        self.retire_device_invitations(user, receipt)
    }
    fn retire_device_invitations(
        &mut self,
        user: &str,
        receipt: Result<ChangeReceipt, ApiError>,
    ) -> Result<ChangeReceipt, ApiError> {
        // A failed directory sync can still publish a suspension or deletion.
        if matches!(
            receipt,
            Ok(_) | Err(ApiError(503, "commit_uncertain_reload_required"))
        ) {
            self.service.device_invitations.revoke_user(user);
        }
        receipt
    }
    pub fn resume_user(&mut self, user: &str, _: EmptyObject) -> Result<ChangeReceipt, ApiError> {
        self.set_suspended(user, false)
    }
    fn set_suspended(&mut self, user: &str, suspended: bool) -> Result<ChangeReceipt, ApiError> {
        self.change(|_, _| {
            Ok((
                ManagementChange::SetClientSuspended {
                    client: ClientId::new(user)?,
                    suspended,
                },
                user.into(),
            ))
        })
    }
    pub fn create_device(
        &mut self,
        user: &str,
        input: AddDevice,
    ) -> Result<ChangeReceipt, ApiError> {
        let state = self.state;
        self.change(|_, _| provision::device(state, user, input))
    }
    pub fn delete_device(&mut self, user: &str, device: &str) -> Result<ChangeReceipt, ApiError> {
        self.change(|_, _| {
            Ok((
                ManagementChange::RemoveDevice {
                    client: ClientId::new(user)?,
                    device: DeviceId::new(device)?,
                },
                device.into(),
            ))
        })
    }
    pub fn create_gateway(&mut self, input: AddGateway) -> Result<ChangeReceipt, ApiError> {
        let state = self.state;
        self.change(|_, _| add_gateway(state, input))
    }
    pub fn delete_gateway(&mut self, gateway: &str) -> Result<ChangeReceipt, ApiError> {
        self.change(|_, _| {
            Ok((
                ManagementChange::RemoveGateway {
                    gateway: NodeId::new(gateway)?,
                },
                gateway.into(),
            ))
        })
    }

    pub(super) fn change(
        &mut self,
        build: impl FnOnce(
            &ManagementDocument,
            &mut ManagementSecrets,
        ) -> Result<(ManagementChange, String), ApiError>,
    ) -> Result<ChangeReceipt, ApiError> {
        self.change_document(build).map(|(receipt, _)| receipt)
    }

    pub(super) fn change_document(
        &mut self,
        build: impl FnOnce(
            &ManagementDocument,
            &mut ManagementSecrets,
        ) -> Result<(ManagementChange, String), ApiError>,
    ) -> Result<(ChangeReceipt, ManagementDocument), ApiError> {
        let document = self.state.document();
        let mut secrets = self.state.secrets().copy_owned().map_err(storage_error)?;
        let (change, id) = build(document, &mut secrets)?;
        let next = provision::apply_change(document, self.revision, &change, &mut secrets)?;
        if next.routing().generation() == self.revision {
            return Ok((
                ChangeReceipt {
                    id,
                    generation: self.revision,
                    distribution: ChangeDistribution::Pending,
                },
                next,
            ));
        }
        self.service
            .store
            .commit_with_verifier(
                &next,
                self.state.node_keys(),
                self.state.admin_verifier(),
                &secrets,
                Some(self.revision),
            )
            .map_err(storage_error)?;
        self.revision = next.routing().generation();
        Ok((
            ChangeReceipt {
                id,
                generation: self.revision,
                distribution: ChangeDistribution::Pending,
            },
            next,
        ))
    }
}

pub(super) fn user_network<'a>(
    document: &'a ManagementDocument,
    client: &Client,
) -> Result<&'a Network, ApiError> {
    document
        .routing()
        .config()
        .networks()
        .iter()
        .find(|n| n.id() == client.network())
        .ok_or(ApiError(500, "missing_network"))
}

fn device_view<'a>(catalog: &'a ClientDevice, network: &'a Network) -> DeviceView<'a> {
    let registered = network.devices().iter().find(|d| d.id() == catalog.id());
    DeviceView {
        id: catalog.id(),
        metadata: catalog.metadata(),
        addresses: registered.map_or(&[], Device::addresses),
        registration: registered.map(|d| DeviceBroadcast {
            broadcast: d.broadcast(),
            effective_broadcast: network.effective_broadcast(d),
        }),
    }
}
fn device_views<'a>(client: &'a Client, network: &'a Network) -> Vec<DeviceView<'a>> {
    client
        .devices()
        .iter()
        .map(|d| device_view(d, network))
        .collect()
}
fn user_view<'a>(state: &'a StoredManagement, client: &'a Client) -> Result<User<'a>, ApiError> {
    let document = state.document();
    let network = user_network(document, client)?;
    Ok(User {
        id: client.id(),
        name: client.name(),
        egresses: super::egress::assignment_list(document, client.id()).egresses,
        suspended: network.suspended(),
        broadcast: network.broadcast(),
        devices: device_views(client, network),
    })
}

fn gateway_view<'a>(
    document: &'a ManagementDocument,
    gateway: &'a GatewayAssignment,
) -> Gateway<'a> {
    let owner = |network: &NetworkId| {
        document
            .clients()
            .iter()
            .find(|client| client.network() == network)
            .map(Client::id)
    };
    Gateway {
        recipient: gateway.recipient(),
        service_public_key: gateway.service_public_key(),
        gateway_public_key: gateway.gateway_public_key(),
        endpoint: gateway.endpoint(),
        endpoints: gateway.endpoints(),
        hostname: gateway.hostname(),
        auto_users: gateway.auto_networks(),
        traffic: gateway.traffic(),
        users: gateway.networks().iter().map(owner).collect(),
        tenants: gateway
            .tenants()
            .iter()
            .map(|tenant| GatewayTenant {
                user: owner(tenant.network()),
                public_key: tenant.public_key(),
            })
            .collect(),
    }
}

pub(super) fn gateway_public_key(bytes: [u8; 32]) -> Result<DevicePublicKey, DomainError> {
    if !canonical_public_key(&bytes) {
        return Err(DomainError::InvalidKey);
    }
    super::registration_public_key(bytes)
}

fn add_gateway(
    state: &StoredManagement,
    mut value: AddGateway,
) -> Result<(ManagementChange, String), ApiError> {
    if !value.users.is_empty() && !value.networks.is_empty() {
        return Err(ApiError(422, "conflicting_scope"));
    }
    let user_network = |id: &str| -> Result<NetworkId, ApiError> {
        state
            .document()
            .clients()
            .iter()
            .find(|client| client.id().as_str() == id)
            .map(|client| client.network().clone())
            .ok_or(ApiError(422, "unknown_user"))
    };
    for user in &value.users {
        value.networks.push(user_network(user)?.as_str().to_owned());
    }
    let automatic = value.auto_networks.unwrap_or(
        value.endpoint.is_some() && value.networks.is_empty() && value.tenants.is_empty(),
    );
    let id = generated_id(value.id)?;
    let public_key = |value: &str| -> Result<DevicePublicKey, ApiError> {
        let bytes = super::decode_key(value).map_err(|_| ApiError(422, "invalid_public_key"))?;
        let key = gateway_public_key(*bytes).map_err(|_| ApiError(422, "invalid_public_key"))?;
        if state.was_server_device_key(&key) {
            return Err(ApiError(422, "invalid_public_key"));
        }
        Ok(key)
    };
    let tenants = value
        .tenants
        .into_iter()
        .map(|tenant| {
            Ok(TenantKeyAssignment::new(
                match (tenant.user, tenant.network) {
                    (Some(user), None) => user_network(&user)?,
                    (None, Some(network)) => NetworkId::new(&network)?,
                    _ => return Err(ApiError(422, "invalid_tenant")),
                },
                public_key(&tenant.public_key)?,
            ))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok((
        ManagementChange::AddGateway {
            assignment: GatewayAssignment::new(
                NodeId::new(&id)?,
                public_key(&value.public_key)?,
                public_key(&value.gateway_public_key)?,
                value
                    .networks
                    .into_iter()
                    .map(|network| NetworkId::new(&network))
                    .collect::<Result<_, _>>()?,
                tenants,
            )?
            .with_endpoint(value.endpoint)?
            .with_traffic(value.traffic)?
            .with_auto_networks(automatic),
        },
        id,
    ))
}
