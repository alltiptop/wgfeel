//! Local UDP adapter for a native WireGuard peer. The native interface holds
//! the independent end-to-end key. This adapter terminates only its outer
//! device session and connects to one local socket and one configured entry.
#[cfg(test)]
mod tests;
mod wire;
pub use wire::{is_pair_transport, valid_pair_transport};

use crate::{MAX_DATAGRAM_SIZE, framing};
use gotatun::{
    noise::{
        Tunn, TunnResult, errors::WireGuardError, index_table::IndexTable,
        rate_limiter::RateLimiter,
    },
    packet::Packet,
    x25519::{PublicKey, StaticSecret},
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};
use wgfeel_core::{DevicePrivateKey, DevicePublicKey};

#[derive(Debug)]
pub struct ClientTransportConfig {
    pub private_key: DevicePrivateKey,
    pub entry_public_key: DevicePublicKey,
    pub entry: SocketAddr,
    pub local_transport: Ipv4Addr,
    pub peer_transport: Ipv4Addr,
    pub listen: SocketAddr,
    pub native_peer: SocketAddr,
}

pub struct ClientTransport {
    local: UdpSocket,
    uplink: UdpSocket,
    entry: SocketAddr,
    local_transport: Ipv4Addr,
    peer_transport: Ipv4Addr,
    limiter: Arc<RateLimiter>,
    tunnel: Tunn,
    receiver: wire::Receiver,
    next_tick: Instant,
    sequence: u64,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid pair transport configuration",
    )
}

impl ClientTransport {
    pub fn bind(config: ClientTransportConfig) -> io::Result<Self> {
        wgfeel_core::validate_node_endpoints(&[config.entry, config.listen, config.native_peer])
            .map_err(|_| invalid())?;
        if !config.listen.ip().is_loopback()
            || !config.native_peer.ip().is_loopback()
            || config.listen.is_ipv4() != config.native_peer.is_ipv4()
            || config.local_transport == config.peer_transport
            || ![config.local_transport, config.peer_transport]
                .into_iter()
                .all(wgfeel_core::pair_transport_address)
        {
            return Err(invalid());
        }
        let secret = StaticSecret::from(*config.private_key.expose_bytes());
        let public = PublicKey::from(&secret);
        let peer = PublicKey::from(*config.entry_public_key.as_bytes());
        if peer == public
            || !wgfeel_core::canonical_public_key(peer.as_bytes())
            || !secret.diffie_hellman(&peer).was_contributory()
        {
            return Err(invalid());
        }
        let limiter = Arc::new(RateLimiter::new(&public, 10));
        let tunnel = Tunn::new(
            secret,
            peer,
            None,
            Some(15),
            IndexTable::from_os_rng(),
            Arc::clone(&limiter),
        );
        let local = UdpSocket::bind(config.listen)?;
        local.connect(config.native_peer)?;
        local.set_nonblocking(true)?;
        let wildcard = if config.entry.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let uplink = UdpSocket::bind(wildcard)?;
        // Keep the local IP wildcard so a renewed uplink can select its current
        // source address. All sends are pinned to entry and ingress compares
        // the full source tuple before handing anything to WireGuard.
        uplink.set_nonblocking(true)?;
        let mut sequence = [0; 8];
        aws_lc_rs::rand::fill(&mut sequence)
            .map_err(|_| io::Error::other("pair transport randomness unavailable"))?;
        let mut transport = Self {
            local,
            uplink,
            entry: config.entry,
            local_transport: config.local_transport,
            peer_transport: config.peer_transport,
            limiter,
            tunnel,
            receiver: Default::default(),
            next_tick: Instant::now(),
            sequence: u64::from_be_bytes(sequence),
        };
        transport.initiate()?;
        Ok(transport)
    }

    fn initiate(&mut self) -> io::Result<()> {
        if let Some(packet) = self.tunnel.format_handshake_initiation(false) {
            self.send_entry(packet.into_bytes().as_ref())?;
        }
        Ok(())
    }

    fn forward_native(&mut self, bytes: &[u8]) -> io::Result<()> {
        if framing::datagram(bytes).is_err() {
            return Ok(());
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("pair transport sequence exhausted"))?;
        for mut frame in wire::frames(
            self.local_transport,
            self.peer_transport,
            self.sequence,
            bytes,
        ) {
            frame.resize(frame.len().next_multiple_of(16), 0);
            match self
                .tunnel
                .encapsulate_with_session(Packet::copy_from(&frame))
            {
                Ok(packet) => self.send_entry(packet.into_bytes().as_ref())?,
                Err(_) => return self.initiate(),
            }
        }
        Ok(())
    }

    fn receive_entry(&mut self, now: Instant, bytes: &[u8]) -> io::Result<()> {
        if framing::datagram(bytes).is_err() {
            return Ok(());
        }
        let result = match self
            .limiter
            .verify_packet(self.entry, Packet::copy_from(bytes))
        {
            Ok(packet) => self.tunnel.handle_incoming_packet(packet),
            Err(result) => result,
        };
        match result {
            TunnResult::WriteToNetwork(packet) => {
                let packet: Packet = packet.into();
                self.send_entry(packet.as_ref())
            }
            TunnResult::WriteToTunnel(packet) => {
                if let Ok(len) = framing::ip_length(packet.as_ref(), true)
                    && let Some(wire) = self.receiver.accept(
                        now,
                        self.peer_transport,
                        self.local_transport,
                        &packet.as_ref()[..len],
                    )
                {
                    sent(self.local.send(&wire), wire.len())?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn send_entry(&self, packet: &[u8]) -> io::Result<()> {
        sent(self.uplink.send_to(packet, self.entry), packet.len())
    }

    /// Service both sockets and the outer WireGuard timers. A
    /// datagram dropped before an outer session exists is retried by the
    /// native handshake timer. No user data waits for a future authorization.
    pub fn poll(&mut self) -> io::Result<bool> {
        let now = Instant::now();
        if now >= self.next_tick {
            self.next_tick = now + Duration::from_millis(250);
            self.receiver.expire(now);
            match self.tunnel.update_timers() {
                Ok(Some(packet)) => {
                    let packet: Packet = packet.into();
                    self.send_entry(packet.as_ref())?;
                }
                Err(WireGuardError::ConnectionExpired) => self.initiate()?,
                _ => (),
            }
        }
        let mut buffer = [0; MAX_DATAGRAM_SIZE + 1];
        let uplink = receive(self.uplink.recv_from(&mut buffer))?;
        if let Some((length, source)) = uplink
            && source == self.entry
        {
            self.receive_entry(now, &buffer[..length])?;
        }
        let local = receive(self.local.recv(&mut buffer))?;
        if let Some(length) = local {
            self.forward_native(&buffer[..length])?;
        }
        Ok(uplink.is_some() || local.is_some())
    }
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    )
}

fn receive<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(input) => Ok(Some(input)),
        Err(e) if transient(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn sent(result: io::Result<usize>, expected: usize) -> io::Result<()> {
    match result {
        Ok(length) if length == expected => Ok(()),
        Ok(_) => Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send")),
        Err(e) if transient(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn run_while(
    config: ClientTransportConfig,
    mut keep_running: impl FnMut() -> bool,
) -> io::Result<()> {
    if !keep_running() {
        return Ok(());
    }
    let mut transport = ClientTransport::bind(config)?;
    while keep_running() {
        if !transport.poll()? {
            #[cfg(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64"
            ))]
            {
                use rustix::event::{PollFd, PollFlags, Timespec, poll};
                let mut sockets = [
                    PollFd::new(&transport.local, PollFlags::IN),
                    PollFd::new(&transport.uplink, PollFlags::IN),
                ];
                let timeout = Timespec {
                    tv_sec: 0,
                    tv_nsec: 250_000_000,
                };
                match poll(&mut sockets, Some(&timeout)) {
                    Ok(_) | Err(rustix::io::Errno::INTR) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            #[cfg(not(all(
                target_os = "linux",
                target_arch = "x86_64",
                target_pointer_width = "64"
            )))]
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
}
