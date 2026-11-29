//! Shared bounded wire protocol; no authority, host sockets or persistent state.
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::{Zeroize, Zeroizing};
pub mod device;
pub mod enrollment;
pub mod http;
pub mod tcp;
pub const MAX_REQUEST_BODY: usize = 65_536;

/// Secrets are intentionally excluded from Debug and logs.
pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub authorization: Option<&'a str>,
    pub if_match: Option<&'a str>,
    pub body: &'a [u8],
}

pub struct Response {
    pub status: u16,
    pub generation: Option<u64>,
    pub body: Vec<u8>,
}
impl Drop for Response {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct ErrorBody {
    /// Machine-readable reason for the failure.
    pub error: &'static str,
}

impl Response {
    pub fn error(status: u16, code: &'static str) -> Self {
        Self {
            status,
            generation: None,
            body: serde_json::json!(ErrorBody { error: code })
                .to_string()
                .into_bytes(),
        }
    }
}

/// Serialize a credential into one allocation. Growing a Vec after writing a
/// secret could leave its old allocation unwiped.
pub fn encode_secret_json(value: &impl serde::Serialize) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    struct Length(usize);
    impl std::io::Write for Length {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or(std::io::ErrorKind::FileTooLarge)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut size = Length(0);
    serde_json::to_writer(&mut size, value)?;
    let mut bytes = Zeroizing::new(vec![0; size.0]);
    let mut dst = bytes.as_mut_slice();
    serde_json::to_writer(&mut dst, value)?;
    let used = size.0 - dst.len();
    bytes.truncate(used);
    Ok(bytes)
}

/// Canonical WireGuard Base64. This helper never echoes or retains rejected input.
pub fn decode_key(text: &str) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    if text.len() != 44 || STANDARD.decode_slice(text, bytes.as_mut_slice()).ok() != Some(32) {
        return Err("invalid key encoding");
    }
    Ok(bytes)
}

pub trait Handler {
    fn handle(&mut self, request: Request<'_>) -> Response;
}
