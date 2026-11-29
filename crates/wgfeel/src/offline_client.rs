//! Device-side commands. These paths never open the administrative API.
use crate::client_files::{read_bounded, read_key, write_new};
use aws_lc_rs::agreement::{PrivateKey, X25519};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{collections::BTreeMap, ffi::OsString, io::Write, path::Path};
use wgfeel_core::DevicePrivateKey;
use zeroize::Zeroizing;
mod pair;
mod profile;

struct Options<'a>(BTreeMap<&'a str, &'a std::ffi::OsStr>);

impl<'a> Options<'a> {
    fn parse(args: &'a [OsString], allowed: &[&str]) -> Result<Self, &'static str> {
        let mut opts = BTreeMap::new();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let name = arg
                .to_str()
                .filter(|name| allowed.contains(name))
                .ok_or("unknown client option")?;
            let value = args
                .next()
                .filter(|x| !x.is_empty() && !x.as_encoded_bytes().starts_with(b"--"))
                .ok_or("missing client option value")?;
            if opts.insert(name, value.as_os_str()).is_some() {
                return Err("duplicate client option");
            }
        }
        Ok(Self(opts))
    }
    fn path(&self, name: &str) -> Result<&'a Path, String> {
        self.0
            .get(name)
            .copied()
            .map(Path::new)
            .ok_or_else(|| format!("missing {name}"))
    }
    fn text(&self, name: &str) -> Result<&'a str, String> {
        self.0
            .get(name)
            .ok_or_else(|| format!("missing {name}"))?
            .to_str()
            .ok_or_else(|| format!("invalid value for {name}"))
    }
    fn optional_address<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, String> {
        self.0
            .get(name)
            .map(|value| {
                value
                    .to_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| format!("invalid protected address for {name}"))
            })
            .transpose()
    }
}

fn public_key(key: &DevicePrivateKey) -> Result<[u8; 32], &'static str> {
    PrivateKey::from_private_key(&X25519, key.expose_bytes())
        .map_err(|_| "invalid WireGuard private key")?
        .compute_public_key()
        .map_err(|_| "invalid WireGuard private key")?
        .as_ref()
        .try_into()
        .map_err(|_| "invalid public key length")
}

fn device_key(path: &Path) -> Result<DevicePrivateKey, &'static str> {
    DevicePrivateKey::new(*read_key(path, true)?).map_err(|_| "invalid WireGuard private key")
}

fn keygen(out: &Path) -> Result<(), String> {
    let mut raw = Zeroizing::new([0; 32]);
    aws_lc_rs::rand::fill(raw.as_mut_slice()).map_err(|_| "cannot generate device key")?;
    // Serialize WireGuard's clamped X25519 scalar, as wg genkey does.
    raw[0] &= 248;
    raw[31] = (raw[31] & 127) | 64;
    let key = DevicePrivateKey::new(*raw).map_err(|_| "cannot generate device key")?;
    let public = public_key(&key)?;
    let mut private = Zeroizing::new([0u8; 45]);
    STANDARD
        .encode_slice(key.expose_bytes(), &mut private[..44])
        .map_err(|_| "cannot encode device key")?;
    private[44] = b'\n';
    write_new(out, private.as_slice())?;
    writeln!(std::io::stdout().lock(), "{}", STANDARD.encode(public))
        .map_err(|_| "private key saved but public key could not be printed".into())
}

fn parameters(path: &Path) -> Result<wgfeel_management::ProfileParameters, &'static str> {
    let bytes = read_bounded(path, wgfeel_management::MAX_PROFILE_PARAMETERS_BYTES, false)?;
    wgfeel_management::ProfileParameters::from_json(&bytes)
}

pub(super) fn run(args: &[OsString]) -> Result<(), String> {
    match args {
        [cmd, rest @ ..] if cmd == "keygen" => {
            let opts = Options::parse(rest, &["--out"])?;
            keygen(opts.path("--out")?)
        }
        [group, cmd, rest @ ..] if group == "profile" && cmd == "build" => {
            let opts = Options::parse(rest, &["--parameters", "--private-key-file", "--out"])?;
            let params = parameters(opts.path("--parameters")?)?;
            let key = device_key(opts.path("--private-key-file")?)?;
            let profile = profile::render(&params, &key).map_err(|e| e.to_string())?;
            Ok(write_new(opts.path("--out")?, &profile)?)
        }
        [group, cmd, rest @ ..] if group == "peer" => pair::run(cmd, rest),
        [cmd, rest @ ..] if cmd == "bridge" => pair::bridge(rest),
        _ => Err("unknown client command. Run wgfeel client --help".into()),
    }
}
