use super::{decode_request, encode_response};
use crate::{Request, Response};
use std::{
    io::{self, Read, Write},
    time::Instant,
};
use zeroize::Zeroizing;

/// A single HTTP request and response over a caller-owned nonblocking stream.
pub struct Connection<S> {
    stream: S,
    input: Zeroizing<Vec<u8>>,
    maximum: usize,
    output: Zeroizing<Vec<u8>>,
    sent: usize,
    deadline: Instant,
}

impl<S: Read + Write> Connection<S> {
    pub fn new(stream: S, maximum: usize, deadline: Instant) -> Self {
        Self {
            stream,
            input: Zeroizing::new(Vec::with_capacity(maximum)),
            maximum,
            output: Zeroizing::new(Vec::new()),
            sent: 0,
            deadline,
        }
    }

    /// Advance one read and one bounded write. The caller drops the stream
    /// when this returns false. Its rejection handler can close silently or
    /// supply an HTTP error response.
    pub fn progress(
        &mut self,
        max_write: usize,
        reject: impl FnOnce(u16, &'static str) -> Option<Response>,
        dispatch: impl FnOnce(Request<'_>) -> Response,
    ) -> bool {
        if Instant::now() >= self.deadline {
            return false;
        }
        if self.output.is_empty() {
            let mut chunk = Zeroizing::new([0; 4096]);
            let count = match self.stream.read(chunk.as_mut_slice()) {
                Ok(0) => return false,
                Ok(count) => count,
                Err(error) => return retry(&error),
            };
            let response = if count > self.maximum - self.input.len() {
                reject(413, "body_too_large")
            } else {
                self.input.extend_from_slice(&chunk[..count]);
                match decode_request(&self.input) {
                    Ok(Some(request)) => Some(dispatch(request)),
                    Ok(None) => return true,
                    Err(error) => reject(error.0, "invalid_http"),
                }
            };
            let Some(response) = response else {
                return false;
            };
            self.output = encode_response(&response);
        }
        let remaining = &self.output[self.sent..];
        match self
            .stream
            .write(&remaining[..remaining.len().min(max_write)])
        {
            Ok(0) => false,
            Ok(count) => {
                self.sent += count;
                self.sent < self.output.len()
            }
            Err(error) => retry(&error),
        }
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}
