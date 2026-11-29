use super::{
    Created, IO_ERROR, Options, Result, Ui, User, broadcast_setting, clean, line, valid_id,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::path::Path;

impl Ui<'_> {
    pub(super) fn device_add(&mut self, mut options: Options) -> Result<()> {
        let get_token = options.take("--get-token").is_some();
        let owner = options.take("--user");
        let name = options.take("--name");
        let key_file = options.take("--public-key-file");
        let out = options.take("--out");
        let broadcast = options
            .take("--broadcast")
            .map(|v| broadcast_setting("device", &v))
            .transpose()?
            .flatten();
        options.finish()?;
        if get_token && key_file.is_some() {
            return Err("--public-key-file cannot be combined with --get-token");
        }
        if !get_token && out.is_some() {
            return Err("--out requires --get-token");
        }
        if let Some(owner) = &owner {
            valid_id(owner)?;
        }
        if name.as_deref().is_some_and(|name| !valid_name(name)) {
            return Err("invalid device name");
        }
        let output = out
            .as_deref()
            .map(Path::new)
            .map(crate::client_files::NewOutput::prepare)
            .transpose()?;
        let Some((user, revision)) = self.select_user(owner.as_deref())? else {
            return Ok(());
        };
        if get_token {
            self.invite_device(&user.id, name.as_deref(), revision, broadcast, output)
        } else {
            self.register_device(
                &user,
                revision,
                name,
                key_file.as_deref().map(Path::new),
                broadcast,
            )
        }
    }

    pub(super) fn register_device(
        &mut self,
        user: &User,
        revision: u64,
        name: Option<String>,
        key_file: Option<&Path>,
        broadcast: Option<bool>,
    ) -> Result<()> {
        let name = match name {
            Some(name) => name,
            None => {
                let mut index = user.devices.len() + 1;
                let mut default = format!("device{index}");
                while user.devices.iter().any(|d| d.name() == default) {
                    index += 1;
                    default = format!("device{index}");
                }
                let Some(value) = line(
                    self.input,
                    self.out,
                    &format!("Enter device name [{default}]: "),
                )?
                else {
                    return Ok(());
                };
                if value.is_empty() {
                    default
                } else if valid_name(&value) {
                    value
                } else {
                    return Err("invalid device name");
                }
            }
        };
        let key = if let Some(path) = key_file {
            crate::client_files::read_key(path, false)?
        } else {
            let value = line(self.input, self.out, "Enter public key: ")?
                .ok_or("device public key required")?;
            wgfeel_protocol::decode_key(&value).map_err(|_| "invalid WireGuard public key")?
        };
        let public = wgfeel_management::registration_public_key(*key)
            .map_err(|_| "invalid WireGuard public key")?;
        let body = serde_json::to_vec(&serde_json::json!({
            "name": name,
            "public_key": STANDARD.encode(public.as_bytes()),
            "broadcast": broadcast
        }))
        .map_err(|_| "cannot encode request")?;
        let result = self.request(
            "POST",
            &format!("/api/v1/users/{}/devices", user.id),
            Some(revision),
            &body,
        )?;
        let created: Created =
            serde_json::from_slice(&result.body).map_err(|_| "invalid device creation response")?;
        valid_id(&created.id)?;
        writeln!(self.out, "Device added: {} ({})", clean(&name), created.id)
            .map_err(|_| IO_ERROR)?;
        self.parameters_hint(&created.id)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.len() <= wgfeel_core::MAX_DEVICE_NAME_BYTES
        && !name.chars().any(char::is_control)
}
