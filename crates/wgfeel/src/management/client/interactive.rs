use super::{Options, Response, USAGE, valid_id};
use serde::Deserialize;
use std::io::{BufRead, Write};
use std::path::Path;

mod devices;
mod egress;
mod pairs;

type Api<'a> = dyn Fn(&str, &str, Option<u64>, &[u8]) -> Result<Response> + 'a;
type Result<T> = std::result::Result<T, &'static str>;
const IO_ERROR: &str = "cannot read or write terminal";

#[derive(Deserialize)]
struct Created {
    id: String,
}

#[derive(Clone, Deserialize)]
struct User {
    id: String,
    name: String,
    suspended: bool,
    broadcast: bool,
    devices: Vec<Device>,
    #[serde(default)]
    egresses: Vec<egress::Assignment>,
}
#[derive(Clone, Deserialize)]
struct Device {
    id: String,
    metadata: Metadata,
    #[serde(default)]
    addresses: Vec<std::net::IpAddr>,
    registration: Option<Broadcast>,
}

#[derive(Clone, Deserialize)]
struct Metadata {
    name: Option<String>,
}
impl Device {
    fn name(&self) -> &str {
        self.metadata.name.as_deref().unwrap_or("Unnamed device")
    }
    fn addresses_display(&self) -> String {
        if self.addresses.is_empty() {
            return "unassigned".into();
        }
        self.addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}
#[derive(Clone, Deserialize)]
struct Broadcast {
    broadcast: Option<bool>,
    effective_broadcast: bool,
}
fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}
impl Broadcast {
    fn display(&self) -> String {
        match self.broadcast {
            Some(value) => on_off(value).into(),
            None => format!("inherit (currently {})", on_off(self.effective_broadcast)),
        }
    }
}
fn broadcast_setting(kind: &str, value: &str) -> Result<Option<bool>> {
    match value {
        "on" => Ok(Some(true)),
        "off" => Ok(Some(false)),
        "inherit" if kind == "device" => Ok(None),
        _ if kind == "device" => Err("device broadcast must be on, off or inherit"),
        _ => Err("user broadcast must be on or off"),
    }
}

fn clean(text: &str) -> String {
    crate::output::escape(text)
}

fn line(input: &mut dyn BufRead, out: &mut dyn Write, prompt: &str) -> Result<Option<String>> {
    write!(out, "{prompt}")
        .and_then(|_| out.flush())
        .map_err(|_| IO_ERROR)?;
    let mut value = String::new();
    if input.read_line(&mut value).map_err(|_| IO_ERROR)? == 0 {
        return Ok(None);
    }
    if value.len() > 1024 {
        return Err("input is too long");
    }
    Ok(Some(value.trim().to_owned()))
}
fn name(input: &mut dyn BufRead, out: &mut dyn Write, prompt: &str) -> Result<Option<String>> {
    loop {
        let Some(value) = line(input, out, prompt)? else {
            return Ok(None);
        };
        if !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control) {
            return Ok(Some(value));
        }
        writeln!(
            out,
            "Enter a name of 1–128 bytes without control characters."
        )
        .map_err(|_| IO_ERROR)?;
    }
}
pub(super) fn confirm(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    question: &str,
) -> Result<bool> {
    let yes = line(input, out, &format!("{question} (y/n) [n]: "))?.as_deref() == Some("y");
    if !yes {
        writeln!(out, "Cancelled.").map_err(|_| IO_ERROR)?;
    }
    Ok(yes)
}
fn choice(input: &mut dyn BufRead, out: &mut dyn Write, count: usize) -> Result<Option<usize>> {
    menu_choice(input, out, count, "0. back / exit", "> ")
}
fn menu_choice(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    count: usize,
    cancel: &str,
    prompt: &str,
) -> Result<Option<usize>> {
    writeln!(out, "{cancel}").map_err(|_| IO_ERROR)?;
    loop {
        let Some(value) = line(input, out, prompt)? else {
            return Ok(None);
        };
        if value.is_empty() || value == "0" {
            return Ok(None);
        }
        if let Ok(n) = value.trim_end_matches('.').parse::<usize>()
            && n > 0
            && n <= count
        {
            return Ok(Some(n - 1));
        }
        writeln!(out, "Choose 1–{count}, or 0 to go back.").map_err(|_| IO_ERROR)?;
    }
}
fn optional_id(options: &mut Options) -> Result<Option<String>> {
    if options.positional.is_empty() {
        Ok(None)
    } else {
        options.id().map(Some)
    }
}

struct Ui<'a> {
    api: &'a Api<'a>,
    input: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
    terminal: bool,
}
impl Ui<'_> {
    fn request(
        &mut self,
        method: &str,
        path: &str,
        revision: Option<u64>,
        body: &[u8],
    ) -> Result<Response> {
        let response = (self.api)(method, path, revision, body)?;
        self.accept(response)
    }
    fn accept(&mut self, response: Response) -> Result<Response> {
        if !(200..300).contains(&response.status) {
            #[derive(Deserialize)]
            struct Error {
                error: String,
            }
            let error: Error = serde_json::from_slice(&response.body)
                .map_err(|_| "invalid Management response")?;
            if error.error == "device_pair_capability_pending" {
                return Err(
                    "waiting for nodes to acknowledge device pair support; check wgfeel config distribution",
                );
            }
            writeln!(self.out, "Management: {}", clean(&error.error)).map_err(|_| IO_ERROR)?;
            return Err("Management rejected request");
        }
        Ok(response)
    }
    fn users(&mut self) -> Result<(Vec<User>, u64)> {
        let response = self.request("GET", "/api/v1/users", None, b"")?;
        #[derive(Deserialize)]
        struct Users {
            users: Vec<User>,
        }
        let users: Users =
            serde_json::from_slice(&response.body).map_err(|_| "invalid user list")?;
        Ok((
            users.users,
            response.generation.ok_or("Management omitted revision")?,
        ))
    }
    fn select_user(&mut self, id: Option<&str>) -> Result<Option<(User, u64)>> {
        let (users, revision) = self.users()?;
        if let Some(id) = id {
            return users
                .into_iter()
                .find(|user| user.id == id)
                .map(|user| Some((user, revision)))
                .ok_or("user not found");
        }
        if users.is_empty() {
            writeln!(self.out, "No users.").map_err(|_| IO_ERROR)?;
            return Ok(None);
        }
        writeln!(self.out, "Select user").map_err(|_| IO_ERROR)?;
        for (i, user) in users.iter().enumerate() {
            writeln!(
                self.out,
                "{}. {}, {} devices ({}){}",
                i + 1,
                clean(&user.name),
                user.devices.len(),
                user.id,
                if user.suspended { " — suspended" } else { "" }
            )
            .map_err(|_| IO_ERROR)?;
        }
        Ok(menu_choice(
            self.input,
            self.out,
            users.len(),
            "0. cancel",
            "Select user [0]: ",
        )?
        .map(|i| (users[i].clone(), revision)))
    }
    fn select_device(&mut self, user: &User) -> Result<Option<Device>> {
        writeln!(self.out, "{}: {}\ndevices", clean(&user.name), user.id).map_err(|_| IO_ERROR)?;
        if user.devices.is_empty() {
            writeln!(self.out, "No devices.").map_err(|_| IO_ERROR)?;
            return Ok(None);
        }
        for (i, device) in user.devices.iter().enumerate() {
            writeln!(
                self.out,
                "{}. {} ({})",
                i + 1,
                clean(device.name()),
                device.addresses_display()
            )
            .map_err(|_| IO_ERROR)?;
        }
        Ok(choice(self.input, self.out, user.devices.len())?.map(|i| user.devices[i].clone()))
    }
    fn find_device(&mut self, id: Option<&str>) -> Result<Option<(User, Device, u64)>> {
        if let Some(id) = id {
            let (users, revision) = self.users()?;
            let mut matches = users.into_iter().filter_map(|user| {
                let device = user.devices.iter().find(|device| device.id == id)?.clone();
                Some((user, device, revision))
            });
            let selected = matches.next().ok_or("device not found")?;
            if matches.next().is_some() {
                return Err("device ID belongs to multiple users; select it from the user menu");
            }
            return Ok(Some(selected));
        }
        let Some((user, revision)) = self.select_user(None)? else {
            return Ok(None);
        };
        Ok(self
            .select_device(&user)?
            .map(|device| (user, device, revision)))
    }
    fn parameters_hint(&mut self, device_id: &str) -> Result<()> {
        writeln!(self.out, "Save the public profile parameters with\nwgfeel device parameters {device_id} --out device.params").map_err(|_| IO_ERROR)
    }
    fn save_parameters(&mut self, user_id: &str, device_id: &str, path: &Path) -> Result<()> {
        valid_id(user_id)?;
        valid_id(device_id)?;
        let response = self.request(
            "GET",
            &format!("/api/v1/users/{user_id}/devices/{device_id}/profile-parameters"),
            None,
            b"",
        )?;
        let parameters = wgfeel_management::ProfileParameters::from_json(&response.body)?;
        if parameters.user_id().as_str() != user_id
            || parameters.device_id().as_str() != device_id
            || response.generation != Some(parameters.revision())
        {
            return Err("Management returned parameters for a different device or revision");
        }
        crate::client_files::write_new(path, &response.body)?;
        writeln!(self.out, "Profile parameters saved.").map_err(|_| IO_ERROR)
    }
    fn invite_device(
        &mut self,
        user_id: &str,
        name: Option<&str>,
        revision: u64,
        broadcast: Option<bool>,
        out: Option<crate::client_files::NewOutput>,
    ) -> Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({"name": name, "broadcast": broadcast}))
            .map_err(|_| "cannot encode request")?;
        let response = self.request(
            "POST",
            &format!("/api/v1/users/{user_id}/device-invitations"),
            Some(revision),
            &body,
        )?;
        #[derive(Deserialize)]
        struct Invitation<'a> {
            token: &'a str,
            expires_in_seconds: u64,
        }
        let invitation: Invitation = serde_json::from_slice(&response.body)
            .map_err(|_| "invalid device invitation response")?;
        if !wgfeel_management::is_device_invitation_format(invitation.token)
            || invitation.expires_in_seconds == 0
        {
            return Err("invalid device invitation response");
        }
        if let Some(output) = out {
            output.publish(invitation.token.as_bytes())?;
            writeln!(
                self.out,
                "Device invitation saved (valid for {} seconds).",
                invitation.expires_in_seconds
            )
            .map_err(|_| IO_ERROR)
        } else {
            if self.terminal {
                writeln!(
                    self.out,
                    "One-time token for {} (valid for {} seconds):",
                    clean(name.unwrap_or(user_id)),
                    invitation.expires_in_seconds
                )
                .map_err(|_| IO_ERROR)?;
            }
            writeln!(self.out, "{}", invitation.token).map_err(|_| IO_ERROR)
        }
    }
    fn add_user(&mut self, supplied: Option<String>, broadcast: bool) -> Result<()> {
        let username = match supplied {
            Some(value) => value,
            None => match name(self.input, self.out, "Username: ")? {
                Some(value) => value,
                None => return Ok(()),
            },
        };
        let (_, revision) = self.users()?;
        let body = serde_json::to_vec(&serde_json::json!({"name":username, "broadcast":broadcast}))
            .map_err(|_| "cannot encode request")?;
        let response = self.request("POST", "/api/v1/users", Some(revision), &body)?;
        let created: Created =
            serde_json::from_slice(&response.body).map_err(|_| "invalid creation response")?;
        valid_id(&created.id)?;
        writeln!(
            self.out,
            "User added: {} ({})",
            clean(&username),
            created.id
        )
        .map_err(|_| IO_ERROR)?;
        Ok(())
    }
    fn remove_user(&mut self, user: User, revision: u64) -> Result<bool> {
        if !confirm(
            self.input,
            self.out,
            &format!(
                "Delete user {} ({}) and all {} devices?",
                clean(&user.name),
                user.id,
                user.devices.len()
            ),
        )? {
            return Ok(false);
        }
        self.request(
            "DELETE",
            &format!("/api/v1/users/{}", user.id),
            Some(revision),
            b"",
        )?;
        writeln!(
            self.out,
            "User deleted: {} ({})",
            clean(&user.name),
            user.id
        )
        .map_err(|_| IO_ERROR)?;
        Ok(true)
    }
    fn remove_device(&mut self, user: &User, device: &Device, revision: u64) -> Result<bool> {
        if !confirm(
            self.input,
            self.out,
            &format!(
                "Delete device {} ({}) from user {} ({})?",
                clean(device.name()),
                device.id,
                clean(&user.name),
                user.id
            ),
        )? {
            return Ok(false);
        }
        self.request(
            "DELETE",
            &format!("/api/v1/users/{}/devices/{}", user.id, device.id),
            Some(revision),
            b"",
        )?;
        writeln!(
            self.out,
            "Device deleted: {} ({})",
            clean(device.name()),
            device.id
        )
        .map_err(|_| IO_ERROR)?;
        Ok(true)
    }
    fn broadcast(
        &mut self,
        user: &User,
        device: Option<&Device>,
        change: Option<(u64, Option<bool>)>,
    ) -> Result<()> {
        let path = match device {
            Some(d) => format!("/api/v1/users/{}/devices/{}/broadcast", user.id, d.id),
            None => format!("/api/v1/users/{}/broadcast", user.id),
        };
        let response = if let Some((revision, value)) = change {
            let body = serde_json::to_vec(&serde_json::json!({"broadcast":value}))
                .map_err(|_| "cannot encode request")?;
            self.request("PUT", &path, Some(revision), &body)?
        } else {
            self.request("GET", &path, None, b"")?
        };
        let status = if device.is_some() {
            serde_json::from_slice::<Broadcast>(&response.body)
                .map_err(|_| "invalid device broadcast response")?
                .display()
        } else {
            #[derive(Deserialize)]
            struct Setting {
                broadcast: bool,
            }
            on_off(
                serde_json::from_slice::<Setting>(&response.body)
                    .map_err(|_| "invalid user broadcast response")?
                    .broadcast,
            )
            .into()
        };
        writeln!(self.out, "Broadcast: {status}").map_err(|_| IO_ERROR)?;
        if change.is_some() {
            writeln!(self.out, "Nodes apply this with the new configuration. Existing /16 profiles already cover the broadcast address.").map_err(|_| IO_ERROR)?;
        }
        Ok(())
    }
    fn device_menu(&mut self, user_id: &str, id: &str) -> Result<()> {
        loop {
            let (user, revision) = self.select_user(Some(user_id))?.ok_or("user not found")?;
            let device = user
                .devices
                .iter()
                .find(|device| device.id == id)
                .ok_or("device not found")?;
            writeln!(
                self.out,
                "\n{}: {}\n{}: {}\nAddresses: {}\nBroadcast: {}\n1. delete\n2. broadcast",
                clean(&user.name),
                user.id,
                clean(device.name()),
                device.id,
                device.addresses_display(),
                device
                    .registration
                    .as_ref()
                    .map_or_else(|| "unassigned".into(), Broadcast::display)
            )
            .map_err(|_| IO_ERROR)?;
            let choices = if device.registration.is_some() {
                writeln!(self.out, "3. save profile parameters").map_err(|_| IO_ERROR)?;
                self.parameters_hint(&device.id)?;
                3
            } else {
                2
            };
            match choice(self.input, self.out, choices)? {
                Some(2) => {
                    if let Some(path) = line(self.input, self.out, "New parameters file: ")?
                        && !path.is_empty()
                    {
                        self.save_parameters(&user.id, &device.id, Path::new(&path))?;
                    }
                }
                Some(1) => {
                    writeln!(self.out, "1. inherit\n2. on\n3. off").map_err(|_| IO_ERROR)?;
                    if let Some(i) = choice(self.input, self.out, 3)? {
                        self.broadcast(
                            &user,
                            Some(device),
                            Some((revision, [None, Some(true), Some(false)][i])),
                        )?;
                    }
                }
                Some(0) => {
                    if self.remove_device(&user, device, revision)? {
                        return Ok(());
                    }
                }
                _ => return Ok(()),
            }
        }
    }
    fn user_menu(&mut self, id: &str) -> Result<()> {
        loop {
            let Some((user, revision)) = self.select_user(Some(id))? else {
                return Ok(());
            };
            writeln!(
                self.out,
                "\n{}: {}\nStatus: {}\nBroadcast: {}\n1. add device\n2. remove user\n3. {} user\n4. show devices\n5. egresses\n6. broadcast",
                clean(&user.name),
                user.id,
                if user.suspended {
                    "suspended"
                } else {
                    "active"
                },
                on_off(user.broadcast),
                if user.suspended { "resume" } else { "suspend" }
            )
            .map_err(|_| IO_ERROR)?;
            if !user.egresses.is_empty() {
                self.describe_assignments(&user.egresses, revision)?;
            }
            match choice(self.input, self.out, 6)? {
                Some(5) => self.broadcast(&user, None, Some((revision, Some(!user.broadcast))))?,
                Some(0) => self.register_device(&user, revision, None, None, None)?,
                Some(1) => {
                    if self.remove_user(user, revision)? {
                        return Ok(());
                    }
                }
                Some(2) => {
                    self.request(
                        "POST",
                        &format!(
                            "/api/v1/users/{}/{}",
                            user.id,
                            if user.suspended { "resume" } else { "suspend" }
                        ),
                        Some(revision),
                        b"{}",
                    )?;
                    writeln!(
                        self.out,
                        "Access {}. Nodes apply this with the new configuration.",
                        if user.suspended {
                            "resumed"
                        } else {
                            "suspended"
                        }
                    )
                    .map_err(|_| IO_ERROR)?;
                }
                Some(4) => self.user_egress_menu(&user.id)?,
                Some(3) => {
                    if let Some(device) = self.select_device(&user)? {
                        self.device_menu(&user.id, &device.id)?;
                    }
                }
                _ => return Ok(()),
            }
        }
    }
    fn user_list(&mut self) -> Result<()> {
        while let Some((user, _)) = self.select_user(None)? {
            self.user_menu(&user.id)?;
        }
        Ok(())
    }
    fn home(&mut self) -> Result<()> {
        loop {
            writeln!(self.out, "1. add user\n2. remove user\n3. show list")
                .map_err(|_| IO_ERROR)?;
            match choice(self.input, self.out, 3)? {
                Some(0) => self.add_user(None, true)?,
                Some(1) => {
                    if let Some((user, revision)) = self.select_user(None)? {
                        self.remove_user(user, revision)?;
                    }
                }
                Some(2) => self.user_list()?,
                _ => return Ok(()),
            }
        }
    }
}
pub(super) fn run(
    kind: &str,
    mut options: Options,
    api: &Api<'_>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    terminal: bool,
) -> Result<()> {
    let mut ui = Ui {
        api,
        input,
        out,
        terminal,
    };
    if kind == "egress" {
        return egress::run(&mut ui, options, false);
    }
    if kind == "user" && options.positional.first().is_some_and(|s| s == "egress") {
        options.positional.remove(0);
        return egress::run(&mut ui, options, true);
    }
    let operation = if options.positional.is_empty() {
        String::new()
    } else {
        options.positional.remove(0)
    };
    // Validate the entire command before any read, prompt or mutation.
    if kind == "device" && operation == "pair" {
        return pairs::run(&mut ui, options);
    }
    if kind == "device" && operation == "parameters" {
        let id = options.id()?;
        let path = options
            .take("--out")
            .filter(|path| !path.is_empty())
            .ok_or(USAGE)?;
        options.finish()?;
        let (user, _, _) = ui.find_device(Some(&id))?.ok_or("device not found")?;
        return ui.save_parameters(&user.id, &id, Path::new(&path));
    }
    if operation == "broadcast" {
        let (id, set) = match options.positional.as_slice() {
            [op] if op == "show" => (None, None),
            [op, id] if op == "show" => (Some(id.clone()), None),
            [op, id, value] if op == "set" => {
                (Some(id.clone()), Some(broadcast_setting(kind, value)?))
            }
            _ => return Err(USAGE),
        };
        if !options.flags.is_empty() {
            return Err(USAGE);
        }
        if let Some(id) = &id {
            valid_id(id)?;
        }
        if kind == "device" {
            if let Some((user, dev, revision)) = ui.find_device(id.as_deref())? {
                ui.broadcast(&user, Some(&dev), set.map(|v| (revision, v)))?;
            }
        } else if let Some((user, revision)) = ui.select_user(id.as_deref())? {
            ui.broadcast(&user, None, set.map(|v| (revision, v)))?;
        }
        return Ok(());
    }
    if kind == "device" && operation == "add" {
        return ui.device_add(options);
    }
    let broadcast = if operation == "add" {
        options
            .take("--broadcast")
            .map(|s| broadcast_setting(kind, &s))
            .transpose()?
            .flatten()
    } else {
        None
    };
    let mut supplied_name = None;
    let mut id = None;
    match (kind, operation.as_str()) {
        ("user", "" | "list") => {}
        ("user", "show") | ("device", "show" | "delete") => id = optional_id(&mut options)?,
        ("user", "add") => {
            if options.positional.len() > 1 {
                return Err(USAGE);
            }
            supplied_name = options.positional.pop();
        }
        ("user", "remove") => id = options.take("--id"),
        _ => return Err(USAGE),
    }
    options.finish()?;
    if let Some(id) = &id {
        valid_id(id)?;
    }
    if supplied_name.as_ref().is_some_and(|n| {
        n.trim() != n || n.is_empty() || n.len() > 128 || n.chars().any(char::is_control)
    }) {
        return Err("invalid name");
    }
    match (kind, operation.as_str()) {
        ("user", "") => ui.home(),
        ("user", "list") => ui.user_list(),
        ("user", "show") => {
            if let Some((user, _)) = ui.select_user(id.as_deref())? {
                ui.user_menu(&user.id)?;
            }
            Ok(())
        }
        ("user", "add") => ui.add_user(supplied_name, broadcast.unwrap_or(true)),
        ("user", "remove") => {
            if let Some((user, revision)) = ui.select_user(id.as_deref())? {
                ui.remove_user(user, revision)?;
            }
            Ok(())
        }
        ("device", "show" | "delete") => {
            if let Some((user, device, revision)) = ui.find_device(id.as_deref())? {
                if operation == "delete" {
                    ui.remove_device(&user, &device, revision)?;
                } else {
                    ui.device_menu(&user.id, &device.id)?;
                }
            }
            Ok(())
        }
        _ => Err(USAGE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn invitation_output_rejects_invalid_paths_before_requests_and_preserves_a_racing_file() {
        use std::{fs, os::unix::fs::DirBuilderExt};

        let dir = std::env::temp_dir().join(format!("wgfeel-invite-out-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let existing = dir.join("existing");
        fs::write(&existing, b"original").unwrap();
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink("missing", &dangling).unwrap();
        let linked_dir = dir.join("linked");
        std::os::unix::fs::symlink(&dir, &linked_dir).unwrap();
        let issue = |path: &Path, api: &Api<'_>| {
            run(
                "device",
                Options::parse(&[
                    "add".into(),
                    "--get-token".into(),
                    "--user".into(),
                    "alice".into(),
                    "--out".into(),
                    path.as_os_str().into(),
                ])
                .unwrap(),
                api,
                &mut std::io::empty(),
                &mut Vec::new(),
                false,
            )
        };
        for path in [
            existing.clone(),
            dangling.clone(),
            dir.clone(),
            dir.join("missing/invite"),
            dir.join("new/"),
            linked_dir.join("invite"),
        ] {
            assert!(issue(&path, &|_, _, _, _| panic!("unexpected API call")).is_err());
        }
        assert_eq!(fs::read(&existing).unwrap(), b"original");
        assert!(dangling.is_symlink());

        let output = dir.join("token");
        assert_eq!(
            issue(&output, &|_, _, _, _| Err("unavailable")),
            Err("unavailable")
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        let result = issue(&output, &|method, path, _, _| {
            let body = match (method, path) {
                ("GET", "/api/v1/users") => {
                    br#"{"users":[{"id":"alice","name":"Alice","suspended":false,"broadcast":true,"devices":[]}]}"#.to_vec()
                }
                ("POST", "/api/v1/users/alice/device-invitations") => {
                    assert!(!output.exists());
                    fs::write(&output, b"concurrent writer").unwrap();
                    serde_json::to_vec(&serde_json::json!({
                        "token": format!("wgfd_{}", "A".repeat(43)), "expires_in_seconds": 300
                    })).unwrap()
                }
                _ => panic!("unexpected API call"),
            };
            Ok(Response {
                status: 200,
                generation: Some(7),
                body,
            })
        });
        assert_eq!(result, Err("output file already exists"));
        assert_eq!(fs::read(output).unwrap(), b"concurrent writer");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shared_device_id_requires_owner_selection_and_card_reads_only_user_details() {
        let api = |method: &str, path: &str, _: Option<u64>, _: &[u8]| {
            assert_eq!((method, path), ("GET", "/api/v1/users"));
            Ok(Response {
                status: 200,
                generation: Some(7),
                body: br#"{"users":[
                    {"id":"alice","name":"Alice","broadcast":true,"suspended":false,
                     "devices":[{"id":"phone","metadata":{"name":"Alice's phone"}}]},
                    {"id":"bob","name":"Bob","broadcast":true,"suspended":false,
                     "devices":[{"id":"phone","metadata":{"name":"Bob's phone"},"registration":{"effective_broadcast":true}}]}
                ]}"#.to_vec(),
            })
        };
        let result = run(
            "device",
            Options::parse(&[
                "parameters".into(),
                "phone".into(),
                "--out".into(),
                "phone.params".into(),
            ])
            .unwrap(),
            &api,
            &mut std::io::empty(),
            &mut Vec::new(),
            false,
        );
        assert_eq!(
            result,
            Err("device ID belongs to multiple users; select it from the user menu")
        );
        let mut screen = Vec::new();
        run(
            "device",
            Options::parse(&["show".into()]).unwrap(),
            &api,
            &mut std::io::Cursor::new("2\n1\n0\n"),
            &mut screen,
            true,
        )
        .unwrap();
        let screen = String::from_utf8(screen).unwrap();
        assert!(
            screen.contains("Bob's phone") && screen.contains("wgfeel device parameters phone")
        );
        assert!(!screen.contains("Alice's phone"));
    }
    #[test]
    fn deletion_uses_displayed_revision_and_never_retries_a_conflict() {
        let calls = RefCell::new(Vec::new());
        let api = |method: &str, path: &str, revision: Option<u64>, _: &[u8]| {
            calls
                .borrow_mut()
                .push((method.to_owned(), path.to_owned(), revision));
            Ok(if method == "GET" {
                Response { status:200, generation:Some(7), body:br#"{"users":[{"id":"u1","name":"Alice","suspended":false,"broadcast":true,"devices":[{"id":"d1","metadata":{"name":"laptop"}}]}]}"#.to_vec() }
            } else {
                Response::error(412, "revision_conflict")
            })
        };
        let mut out = Vec::new();
        assert!(
            run(
                "device",
                Options::parse(&["delete".into(), "d1".into()]).unwrap(),
                &api,
                &mut std::io::Cursor::new("y\n"),
                &mut out,
                true
            )
            .is_err()
        );
        assert_eq!(
            *calls.borrow(),
            vec![
                ("GET".into(), "/api/v1/users".into(), None),
                (
                    "DELETE".into(),
                    "/api/v1/users/u1/devices/d1".into(),
                    Some(7)
                )
            ]
        );
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("laptop (d1) from user Alice (u1)"));
        assert!(output.contains("revision_conflict"));
    }

    #[test]
    fn device_list_displays_ip_addresses_instead_of_device_ids() {
        let api = |method: &str, path: &str, _: Option<u64>, _: &[u8]| {
            assert_eq!((method, path), ("GET", "/api/v1/users"));
            Ok(Response {
                status: 200,
                generation: Some(7),
                body: br#"{"users":[{"id":"u1","name":"Alice","suspended":false,"broadcast":true,"devices":[{"id":"dev-1","metadata":{"name":"laptop"},"addresses":["10.203.0.2","fd77:77::2"]},{"id":"dev-2","metadata":{"name":"spare"},"addresses":[]}]}]}"#.to_vec(),
            })
        };
        let mut out = Vec::new();
        run(
            "device",
            Options::parse(&["show".into()]).unwrap(),
            &api,
            &mut std::io::Cursor::new("1\n0\n"),
            &mut out,
            true,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("1. laptop (10.203.0.2, fd77:77::2)\n"));
        assert!(output.contains("2. spare (unassigned)\n"));
        assert!(!output.contains("dev-1"));
        assert!(!output.contains("dev-2"));
    }
}
