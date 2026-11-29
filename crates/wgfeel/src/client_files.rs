use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FileType, Mode, OFlags},
    process::geteuid,
};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

fn parent(path: &Path) -> Result<(OwnedFd, OsString), &'static str> {
    let absolute = std::path::absolute(path).map_err(|_| "invalid client file path")?;
    wgfeel_host::private_paths::owned_parent(&absolute)
}

pub(super) fn read_bounded(
    path: &Path,
    limit: usize,
    private: bool,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let (directory, name) = parent(path)?;
    let fd = fs::openat(
        &directory,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| "cannot open client input file")?;
    let stat = fs::fstat(&fd).map_err(|_| "cannot inspect client input file")?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_size < 0
        || stat.st_size as u64 > limit as u64
    {
        return Err("client input must be a regular file within its size limit");
    }
    if private
        && (stat.st_uid != geteuid().as_raw()
            || stat.st_nlink != 1
            || !matches!(stat.st_mode & 0o7777, 0o400 | 0o600))
    {
        return Err(
            "private key requires an owned regular file with mode 0400 or 0600 and one link",
        );
    }
    // Reserve the entire read limit before any secret enters the buffer.
    let mut buffer = Zeroizing::new(vec![0; limit + 1]);
    let mut reader = File::from(fd);
    let mut n = 0;
    while n < buffer.len() {
        match reader.read(&mut buffer[n..]) {
            Ok(0) => break,
            Ok(bytes) => n += bytes,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("cannot read client input file"),
        }
    }
    if n > limit {
        return Err("client input exceeds size limit");
    }
    buffer.truncate(n);
    Ok(buffer)
}

pub(super) fn read_key(path: &Path, private: bool) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let bytes = read_bounded(path, 46, private)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "invalid WireGuard key file")?;
    let key = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    wgfeel_protocol::decode_key(key)
}

pub(super) struct NewOutput {
    directory: OwnedFd,
    destination: OsString,
    temporary: String,
    file: File,
    published: bool,
}

impl NewOutput {
    /// Verify the destination and open a private staging file before obtaining a credential.
    pub(super) fn prepare(path: &Path) -> Result<Self, &'static str> {
        let raw = path.as_os_str().as_encoded_bytes();
        if raw.ends_with(b"/") || raw.ends_with(b"/.") {
            return Err("client output path must name a file");
        }
        let (directory, destination) = parent(path)?;
        match fs::statat(&directory, &destination, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err("output file already exists"),
            Err(rustix::io::Errno::NOENT) => (),
            Err(_) => return Err("cannot inspect client output destination"),
        }
        let mut random = [0u8; 16];
        aws_lc_rs::rand::fill(&mut random).map_err(|_| "cannot prepare client output")?;
        let temporary = format!(".wgfeel-{:032x}", u128::from_ne_bytes(random));
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = fs::openat(
            &directory,
            temporary.as_str(),
            flags,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| "cannot create client output file")?;
        let output = Self {
            directory,
            destination,
            temporary,
            file: File::from(fd),
            published: false,
        };
        fs::fchmod(&output.file, Mode::RUSR | Mode::WUSR)
            .map_err(|_| "cannot protect client output")?;
        Ok(output)
    }

    pub(super) fn publish(mut self, bytes: &[u8]) -> Result<(), &'static str> {
        self.file
            .write_all(bytes)
            .map_err(|_| "cannot write client output")?;
        self.file
            .sync_all()
            .map_err(|_| "cannot sync client output")?;
        fs::renameat_with(
            &self.directory,
            self.temporary.as_str(),
            &self.directory,
            &self.destination,
            fs::RenameFlags::NOREPLACE,
        )
        .map_err(|err| {
            if err == rustix::io::Errno::EXIST {
                "output file already exists"
            } else {
                "cannot publish client output"
            }
        })?;
        self.published = true;
        fs::fsync(&self.directory).map_err(|_| "output published but directory sync failed")
    }
}

impl Drop for NewOutput {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::unlinkat(&self.directory, self.temporary.as_str(), AtFlags::empty());
        }
    }
}

/// Publish a complete owner-only file, including on a retry or concurrent creation.
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    NewOutput::prepare(path)?.publish(bytes)
}
