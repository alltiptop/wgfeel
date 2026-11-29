//! A device invitation authorizes one external public key under one stored owner.
//! The single management service serializes redemption and holds only token digests.
//! Restarting main invalidates every outstanding invitation, including on crash.
use super::{
    ApiError, ManagementService, ProfileParameters, Request, Response,
    models::AddDevice,
    openapi::{Builder, CredentialPayload, Payload},
    operations::{Context, user_network},
    provision,
    routes::Kind,
    storage_error,
};
use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Instant};
use wgfeel_core::{ClientId, DeviceMetadata, MAX_CLIENT_DEVICES};
use zeroize::Zeroizing;

pub(super) const REDEEM_PATH: &str = "/api/v1/device-enrollment";
const DENIED: ApiError = ApiError(401, "invalid_device_invitation");

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Options {
    /// Optional device name chosen by the administrator. Otherwise supply it at registration.
    name: Option<String>,
    broadcast: Option<bool>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Claim<'a> {
    /// Single-use invitation that selects the owner of this device.
    device_token: &'a str,
    /// Required if the invitation has no preset name.
    name: Option<String>,
    /// Base64 public key generated on the registering device.
    public_key: String,
}
#[derive(Serialize, JsonSchema)]
pub(super) struct Issued {
    /// Returned once. Only the intended device should receive this credential.
    #[schemars(with = "String")]
    token: Zeroizing<String>,
    expires_in_seconds: u64,
}

struct Pending {
    owner: ClientId,
    options: Options,
    deadline: Instant,
}
#[derive(Default)]
pub(super) struct Invitations(BTreeMap<[u8; 32], Pending>);

pub fn is_device_invitation_format(token: &str) -> bool {
    token.strip_prefix("wgfd_").is_some_and(|value| {
        value.len() == 43
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn fingerprint(token: &str) -> [u8; 32] {
    digest(&SHA256, token.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}
impl Invitations {
    fn issue(
        &mut self,
        owner: ClientId,
        options: Options,
        now: Instant,
    ) -> Result<Issued, ApiError> {
        self.0.retain(|_, pending| pending.deadline > now);
        if self.0.len() >= MAX_CLIENT_DEVICES {
            return Err(ApiError(409, "device_invitation_limit"));
        }
        let mut random = Zeroizing::new([0; 32]);
        aws_lc_rs::rand::fill(random.as_mut_slice())
            .map_err(|_| ApiError(503, "randomness_unavailable"))?;
        let mut token = Zeroizing::new(String::with_capacity(48));
        token.push_str("wgfd_");
        URL_SAFE_NO_PAD.encode_string(random.as_slice(), &mut token);
        let std::collections::btree_map::Entry::Vacant(slot) = self.0.entry(fingerprint(&token))
        else {
            return Err(ApiError(503, "randomness_unavailable"));
        };
        slot.insert(Pending {
            owner,
            options,
            deadline: now + super::INVITATION_LIFETIME,
        });
        Ok(Issued {
            token,
            expires_in_seconds: super::INVITATION_LIFETIME.as_secs(),
        })
    }

    fn authorized(&self, token: &str, now: Instant) -> Result<([u8; 32], &Pending), ApiError> {
        if !is_device_invitation_format(token) {
            return Err(DENIED);
        }
        let key = fingerprint(token);
        let pending = self
            .0
            .get(&key)
            .filter(|p| p.deadline > now)
            .ok_or(DENIED)?;
        Ok((key, pending))
    }

    pub(super) fn revoke_user(&mut self, user: &str) {
        self.0.retain(|_, p| p.owner.as_str() != user);
    }
}

impl Context<'_> {
    pub(super) fn issue_device_invitation(
        &mut self,
        user: &str,
        options: Options,
    ) -> Result<CredentialPayload<Issued>, ApiError> {
        let owner = self.user(user)?;
        if user_network(self.state.document(), owner)?.suspended() {
            return Err(ApiError(409, "user_suspended"));
        }
        if options.name.as_ref().is_some_and(|n| n.trim() != n) {
            return Err(ApiError(422, "invalid_device_name"));
        }
        DeviceMetadata::new(options.name.clone(), None)?;
        self.service
            .device_invitations
            .issue(owner.id().clone(), options, Instant::now())
            .map(CredentialPayload)
    }
}
impl ManagementService {
    pub(super) fn redeem_device(
        &mut self,
        state: &wgfeel_store::StoredManagement,
        request: Request<'_>,
    ) -> Result<Response, ApiError> {
        if request.if_match.is_some() {
            return Err(ApiError(400, "unexpected_revision"));
        }
        if request.body.len() > 2048 {
            return Err(ApiError(413, "body_too_large"));
        }
        let claim: Claim<'_> =
            serde_json::from_slice(request.body).map_err(|_| ApiError(400, "invalid_json"))?;
        let (digest, pending) = self
            .device_invitations
            .authorized(claim.device_token, Instant::now())?;
        let owner = state
            .document()
            .clients()
            .iter()
            .find(|c| c.id() == &pending.owner)
            .ok_or(DENIED)?;
        if user_network(state.document(), owner)?.suspended() {
            return Err(DENIED);
        }
        let user = owner.id().as_str();
        let name = match (&pending.options.name, claim.name) {
            (Some(preset), Some(name)) if preset != &name => {
                return Err(ApiError(422, "device_name_mismatch"));
            }
            (Some(preset), _) => preset.clone(),
            (None, Some(name)) if name.trim() == name => name,
            _ => return Err(ApiError(422, "device_name_required")),
        };
        let device = AddDevice {
            name,
            broadcast: pending.options.broadcast,
            description: None,
            public_key: claim.public_key,
            gateway: None,
            addresses: Vec::new(),
        };
        let (change, id) = provision::device(state, user, device)?;
        let mut secrets = state.secrets().copy_owned().map_err(storage_error)?;
        let revision = state.document().routing().generation();
        let next = provision::apply_change(state.document(), revision, &change, &mut secrets)?;
        // Build the exact response before publishing: a missing entry or invalid
        // key leaves the invitation usable and creates no partial registration.
        let body = provision::profile_parameters(&next, user, &id)?.encode()?;
        match self.store.commit_with_verifier(
            &next,
            state.node_keys(),
            state.admin_verifier(),
            &secrets,
            Some(revision),
        ) {
            Ok(()) => (),
            Err(wgfeel_store::StoreError::CommitUncertain) => {
                self.device_invitations.0.remove(&digest);
                return Err(storage_error(wgfeel_store::StoreError::CommitUncertain));
            }
            Err(err) => return Err(storage_error(err)),
        }
        self.device_invitations.0.remove(&digest);
        Ok(Response {
            status: 201,
            generation: Some(next.routing().generation()),
            body,
        })
    }
}

pub(super) fn describe(api: &mut Builder) {
    let input = api.input::<Claim>();
    api.operation::<ProfileParameters>(REDEEM_PATH, Kind::Redeem, "redeem_device_invitation",
        &["Register one device and receive its public WireGuard profile parameters.",
          "Authenticate with the administrator bearer. Send device_token and public_key in JSON. Include name when it was not preset. Main selects the owner from the single-use invitation."],
        Some(input), &[409, 422]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoking_one_users_tokens_preserves_other_users_tokens_until_their_deadline() {
        let now = Instant::now();
        let mut invitations = Invitations::default();
        let mut issue = |user| {
            invitations
                .issue(
                    ClientId::new(user).unwrap(),
                    Options {
                        name: Some("Phone".into()),
                        broadcast: None,
                    },
                    now,
                )
                .unwrap_or_else(|_| panic!("could not issue test invitation"))
                .token
        };
        let a = issue("alice");
        let b = issue("bob");
        assert!(a != b);
        invitations.revoke_user("alice");
        assert!(invitations.authorized(&a, now).is_err());
        assert!(invitations.authorized(&b, now).is_ok());
        assert!(
            invitations
                .authorized(&b, now + super::super::INVITATION_LIFETIME)
                .is_err()
        );
    }
}
