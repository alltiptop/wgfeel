use serde::Serialize;
use std::io;
use zeroize::Zeroizing;

pub fn encoded_json_len_bounded<T: Serialize + ?Sized>(
    value: &T,
    max_bytes: usize,
) -> serde_json::Result<usize> {
    struct BoundedCount {
        written: usize,
        max: usize,
    }

    impl io::Write for BoundedCount {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written = self
                .written
                .checked_add(buf.len())
                .filter(|&total| total <= self.max)
                .ok_or(io::ErrorKind::FileTooLarge)?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut counter = BoundedCount {
        written: 0,
        max: max_bytes,
    };
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.written)
}

/// Serialize a secret-bearing value into one exact allocation without reallocating.
pub fn encode_secret_json_bounded<T: Serialize + ?Sized>(
    value: &T,
    max_bytes: usize,
) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let len = encoded_json_len_bounded(value, max_bytes)?;
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    let mut dst = bytes.as_mut_slice();
    serde_json::to_writer(&mut dst, value)?;
    let remaining = dst.len();
    bytes.truncate(len - remaining);
    Ok(bytes)
}
