use super::{IO_ERROR, Options, Result, USAGE, Ui, clean, confirm, valid_id};
use serde::Deserialize;
use wgfeel_core::DeviceId;

pub(super) fn run(ui: &mut Ui<'_>, mut options: Options) -> Result<()> {
    let user_id = options
        .take("--user")
        .ok_or("device pair requires --user ID")?;
    valid_id(&user_id)?;
    let args = std::mem::take(&mut options.positional);
    let path = format!("/api/v1/users/{user_id}/device-pairs");
    if args.as_slice() == ["list"] {
        options.finish()?;
        #[derive(Deserialize)]
        struct Pairs {
            pairs: Vec<[DeviceId; 2]>,
        }
        let response = ui.request("GET", &path, None, b"")?;
        let data: Pairs =
            serde_json::from_slice(&response.body).map_err(|_| "invalid device pair list")?;
        if data.pairs.is_empty() {
            return writeln!(ui.out, "No device pairs.").map_err(|_| IO_ERROR);
        }
        for [first, second] in data.pairs {
            writeln!(ui.out, "{}  {}", first.as_str(), second.as_str()).map_err(|_| IO_ERROR)?;
        }
        return Ok(());
    }
    options.take("--devices");
    options.finish()?;
    let [operation, first, second] = args.as_slice() else {
        return Err(USAGE);
    };
    if !matches!(operation.as_str(), "add" | "remove") {
        return Err(USAGE);
    }
    valid_id(first)?;
    valid_id(second)?;
    if first == second {
        return Err("a device pair requires two distinct devices");
    }
    let (user, revision) = ui.select_user(Some(&user_id))?.ok_or("user not found")?;
    let name = |id| {
        user.devices
            .iter()
            .find(|d| d.id == id)
            .map(|d| clean(d.name()))
            .ok_or("device does not belong to this user")
    };
    let pair = format!(
        "{} ({first}) and {} ({second})",
        name(first.as_str())?,
        name(second.as_str())?
    );
    let target = format!("{path}/{first}/{second}");
    let (method, body, outcome): (_, &[u8], _) = if operation == "remove" {
        if !confirm(
            ui.input,
            ui.out,
            &format!(
                "Remove the device pair {pair} from user {} ({user_id})?",
                clean(&user.name)
            ),
        )? {
            return Ok(());
        }
        ("DELETE", b"", "removed")
    } else {
        ("PUT", b"{}", "registered")
    };
    let response = ui.request(method, &target, Some(revision), body)?;
    #[derive(Deserialize)]
    struct Receipt {
        generation: u64,
        distribution: String,
    }
    let receipt: Receipt = serde_json::from_slice(&response.body)
        .map_err(|_| "invalid change receipt; check the device pair list before retrying")?;
    if receipt.distribution != "pending" || response.generation != Some(receipt.generation) {
        return Err("unexpected change receipt; check the device pair list before retrying");
    }
    writeln!(ui.out, "Device pair {outcome}: {pair}\nRevision {}. Distribution pending. Check delivery with `wgfeel config distribution`.", receipt.generation).map_err(|_| IO_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::client::Response;
    use std::{cell::RefCell, ffi::OsString, io::Cursor};

    #[test]
    fn pair_commands_use_the_owner_and_displayed_revision_and_require_removal_confirmation() {
        let changes = RefCell::new(Vec::new());
        let api = |method: &str, target: &str, revision, body: &[u8]| {
            let payload: &[u8] = match (method, target) {
                ("GET", "/api/v1/users") => br#"{"users":[{"id":"alice","name":"Alice",
                    "suspended":false,"broadcast":true,"devices":[
                    {"id":"a","metadata":{"name":"Laptop"}},{"id":"b","metadata":{"name":"Phone"}}]}]}"#,
                ("GET", "/api/v1/users/alice/device-pairs") => br#"{"pairs":[["a","b"]]}"#,
                ("PUT" | "DELETE", "/api/v1/users/alice/device-pairs/a/b") => {
                    changes.borrow_mut().push((method.to_owned(), revision, body.to_vec()));
                    if method == "DELETE" {
                        return Ok(Response::error(412, "revision_conflict"));
                    }
                    br#"{"id":"alice","generation":14,"distribution":"pending"}"#
                }
                _ => panic!("unexpected pair request"),
            };
            Ok(Response {
                status: 200,
                generation: Some(14),
                body: payload.to_vec(),
            })
        };
        let command = |args: &[&str], input: &str| {
            let args = args.iter().map(OsString::from).collect::<Vec<_>>();
            let mut out = Vec::new();
            let result = super::super::run(
                "device",
                Options::parse(&args).unwrap(),
                &api,
                &mut Cursor::new(input),
                &mut out,
                false,
            );
            (result, String::from_utf8(out).unwrap())
        };
        assert_eq!(
            command(&["pair", "list", "--user", "alice"], ""),
            (Ok(()), "a  b\n".into())
        );
        let add = command(
            &["pair", "add", "--user", "alice", "--devices", "a", "b"],
            "",
        );
        assert!(
            add.0.is_ok()
                && add.1.contains("Laptop (a) and Phone (b)")
                && add.1.contains("Distribution pending")
        );
        let remove = ["pair", "remove", "a", "b", "--user", "alice"];
        assert!(command(&remove, "").1.contains("Cancelled."));
        assert!(
            command(&["pair", "add", "a", "other", "--user", "alice"], "")
                .0
                .is_err()
        );
        let conflict = command(&remove, "y\n");
        assert!(conflict.0.is_err() && conflict.1.contains("revision_conflict"));
        assert_eq!(
            *changes.borrow(),
            [
                ("PUT".into(), Some(14), b"{}".to_vec()),
                ("DELETE".into(), Some(14), Vec::new()),
            ]
        );
    }
}
