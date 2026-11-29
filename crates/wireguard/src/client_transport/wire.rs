use crate::{MAX_DATAGRAM_SIZE, framing};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

pub(super) const PORT: u16 = 49732;
const MAGIC: &[u8; 8] = b"WGFPAIR\x01";
const HEADER: usize = 48;
// Each encrypted carrier also fits one ordinary mesh chunk of 1024 bytes.
pub(super) const CHUNK: usize = 944;
const _: () = assert!(HEADER + CHUNK + 32 == 1024 && MAX_DATAGRAM_SIZE <= 2 * CHUNK);

/// Reserve the tuple even for unknown versions. Recognize marked UDP payloads
/// on other ports too, before DNS, discovery or provider routing can use them.
pub fn is_pair_transport(packet: &[u8]) -> bool {
    let udp = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.get(9) == Some(&17) => packet.get(usize::from(packet[0] & 15) * 4..),
        Some(6) if packet.get(6) == Some(&17) => packet.get(40..),
        _ => None,
    };
    udp.is_some_and(|u| {
        (u.get(..2) == Some(&PORT.to_be_bytes()) && u.get(2..4) == Some(&PORT.to_be_bytes()))
            || u.get(8..15) == Some(&MAGIC[..7])
    })
}

pub fn valid_pair_transport(packet: &[u8]) -> bool {
    fragment(packet).is_some()
}

pub(super) fn frames(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    sequence: u64,
    wire: &[u8],
) -> impl Iterator<Item = Vec<u8>> + '_ {
    wire.chunks(CHUNK).enumerate().map(move |(index, chunk)| {
        let len = HEADER + chunk.len();
        let mut ip = vec![0; len];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[6] = 0x40;
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&source.octets());
        ip[16..20].copy_from_slice(&destination.octets());
        let checksum = framing::finish(framing::sum(&ip[..20]));
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        ip[20..22].copy_from_slice(&PORT.to_be_bytes());
        ip[22..24].copy_from_slice(&PORT.to_be_bytes());
        ip[24..26].copy_from_slice(&((len - 20) as u16).to_be_bytes());
        ip[28..36].copy_from_slice(MAGIC);
        ip[36..44].copy_from_slice(&sequence.to_be_bytes());
        ip[44..46].copy_from_slice(&(wire.len() as u16).to_be_bytes());
        ip[46..48].copy_from_slice(&((index * CHUNK) as u16).to_be_bytes());
        ip[HEADER..].copy_from_slice(chunk);
        let checksum = framing::finish(udp_sum(&ip));
        ip[26..28].copy_from_slice(&if checksum == 0 { u16::MAX } else { checksum }.to_be_bytes());
        ip
    })
}

fn udp_sum(ip: &[u8]) -> u32 {
    framing::sum(&ip[12..20]) + 17 + (ip.len() - 20) as u32 + framing::sum(&ip[20..])
}

struct Fragment<'a> {
    id: u64,
    total: usize,
    offset: usize,
    data: &'a [u8],
}

fn fragment(ip: &[u8]) -> Option<Fragment<'_>> {
    if !(HEADER + 1..=HEADER + CHUNK).contains(&ip.len())
        || ip[0] != 0x45
        || ip[6..8] != [0x40, 0]
        || ip[8] == 0
        || ip[9] != 17
        || usize::from(u16::from_be_bytes(ip[2..4].try_into().ok()?)) != ip.len()
        || framing::finish(framing::sum(&ip[..20])) != 0
        || ip[20..22] != PORT.to_be_bytes()
        || ip[22..24] != PORT.to_be_bytes()
        || usize::from(u16::from_be_bytes(ip[24..26].try_into().ok()?)) != ip.len() - 20
        || ip[26..28] == [0, 0]
        || framing::finish(udp_sum(ip)) != 0
        || ip[28..36] != *MAGIC
        || ip[12..16] == ip[16..20]
        || !wgfeel_core::pair_transport_address(Ipv4Addr::from(
            <[u8; 4]>::try_from(&ip[12..16]).ok()?,
        ))
        || !wgfeel_core::pair_transport_address(Ipv4Addr::from(
            <[u8; 4]>::try_from(&ip[16..20]).ok()?,
        ))
    {
        return None;
    }
    let total = usize::from(u16::from_be_bytes(ip[44..46].try_into().ok()?));
    let offset = usize::from(u16::from_be_bytes(ip[46..48].try_into().ok()?));
    if !(32..=MAX_DATAGRAM_SIZE).contains(&total)
        || !matches!(offset, 0 | CHUNK)
        || offset >= total
        || ip.len() - HEADER != CHUNK.min(total - offset)
    {
        return None;
    }
    let data = &ip[HEADER..];
    if offset == 0 {
        if total <= CHUNK {
            framing::datagram(data).ok()?;
        } else if data.get(..4) != Some(&[4, 0, 0, 0]) {
            return None;
        }
    }
    Some(Fragment {
        id: u64::from_be_bytes(ip[36..44].try_into().ok()?),
        total,
        offset,
        data,
    })
}

struct Part {
    expires: Instant,
    total: usize,
    offset: usize,
    data: Vec<u8>,
}

#[derive(Default)]
pub(super) struct Receiver(BTreeMap<u64, Part>);

impl Receiver {
    pub(super) fn expire(&mut self, now: Instant) {
        self.0.retain(|_, p| p.expires > now);
    }

    pub(super) fn accept(
        &mut self,
        now: Instant,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        ip: &[u8],
    ) -> Option<Vec<u8>> {
        let f = fragment(ip)?;
        if ip[12..16] != source.octets() || ip[16..20] != destination.octets() {
            return None;
        }
        if f.total <= CHUNK {
            return Some(f.data.to_vec());
        }
        self.expire(now);
        if let Some(other) = self.0.remove(&f.id) {
            if other.total != f.total {
                return None;
            }
            if other.offset == f.offset {
                if other.data == f.data {
                    self.0.insert(f.id, other);
                }
                return None;
            }
            let mut wire = vec![0; f.total];
            wire[other.offset..other.offset + other.data.len()].copy_from_slice(&other.data);
            wire[f.offset..f.offset + f.data.len()].copy_from_slice(f.data);
            framing::datagram(&wire).ok()?;
            return Some(wire);
        }
        if self.0.len() < 32 {
            self.0.insert(
                f.id,
                Part {
                    expires: now + Duration::from_secs(2),
                    total: f.total,
                    offset: f.offset,
                    data: f.data.to_vec(),
                },
            );
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gotatun::{
        noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
        packet::{Packet, WgKind},
        x25519::{PublicKey, StaticSecret},
    };
    use std::{net::SocketAddr, sync::Arc};

    #[test]
    fn inner_cookie_challenge_confirmation_and_rekey_survive_carriage() {
        let a = Ipv4Addr::new(10, 5, 0, 2);
        let b = Ipv4Addr::new(10, 5, 0, 3);
        let peer = |mine: u8, theirs: u8, threshold| {
            let secret = StaticSecret::from([mine; 32]);
            let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&secret), threshold));
            let remote = PublicKey::from(&StaticSecret::from([theirs; 32]));
            let tunnel = Tunn::new(
                secret,
                remote,
                None,
                None,
                IndexTable::from_os_rng(),
                Arc::clone(&limiter),
            );
            (tunnel, limiter)
        };
        let (mut initiator, a_limiter) = peer(3, 7, 1000);
        let (mut responder, b_limiter) = peer(7, 3, 0);
        let mut receiver = Receiver::default();
        let mut sequence = 0;
        let mut deliver = |source, dest, raw: WgKind, limiter: &RateLimiter, engine: &mut Tunn| {
            sequence += 1;
            let packet: Packet = raw.into();
            let recovered = frames(source, dest, sequence, packet.as_ref())
                .find_map(|f| receiver.accept(Instant::now(), source, dest, &f))
                .unwrap();
            assert_eq!(recovered, packet.as_ref());
            match limiter.verify_packet(
                SocketAddr::from((source, PORT)),
                Packet::copy_from(&recovered),
            ) {
                Ok(p) => engine.handle_incoming_packet(p),
                Err(result) => result,
            }
        };
        let initial = initiator.format_handshake_initiation(false).unwrap();
        let TunnResult::WriteToNetwork(cookie) =
            deliver(a, b, initial.into(), &b_limiter, &mut responder)
        else {
            panic!("expected cookie");
        };
        assert!(matches!(cookie, WgKind::CookieReply(_)));
        assert!(matches!(
            deliver(b, a, cookie, &a_limiter, &mut initiator),
            TunnResult::Done
        ));
        let mut previous_index = None;
        for marker in [b"original", b"rekeyed!"] {
            let handshake = initiator.format_handshake_initiation(true).unwrap();
            let our_index = handshake.sender_idx.get();
            assert_ne!(previous_index, Some(our_index));
            previous_index = Some(our_index);
            let TunnResult::WriteToNetwork(response) =
                deliver(a, b, handshake.into(), &b_limiter, &mut responder)
            else {
                panic!("expected handshake response");
            };
            let TunnResult::WriteToNetwork(confirmation) =
                deliver(b, a, response, &a_limiter, &mut initiator)
            else {
                panic!("expected confirmation");
            };
            assert!(
                matches!(deliver(a,b,confirmation,&b_limiter,&mut responder), TunnResult::WriteToTunnel(p) if p.is_empty())
            );
            let data = responder
                .encapsulate_with_session(Packet::copy_from(marker))
                .unwrap();
            assert!(
                matches!(deliver(b,a,data.into(),&a_limiter,&mut initiator), TunnResult::WriteToTunnel(p) if p.as_ref() == marker)
            );
        }
    }

    #[test]
    fn retained_fragments_are_scoped_by_both_addresses_sequence_and_expiry() {
        let a = Ipv4Addr::new(10, 5, 0, 2);
        let b = Ipv4Addr::new(10, 5, 0, 3);
        let mut wire = vec![0; MAX_DATAGRAM_SIZE];
        wire[..4].copy_from_slice(&4u32.to_le_bytes());
        for (offset, byte) in wire[4..].iter_mut().enumerate() {
            *byte = (offset % 239) as u8;
        }
        let frames: Vec<_> = frames(a, b, 9, &wire).collect();
        let now = Instant::now();
        let mut receiver = Receiver::default();
        assert_eq!(receiver.accept(now, a, b, &frames[1]), None);
        assert_eq!(receiver.accept(now, b, a, &frames[0]), None);
        assert_eq!(receiver.accept(now, a, b, &frames[1]), None);
        assert_eq!(receiver.accept(now, a, b, &frames[0]), Some(wire));
        assert_eq!(receiver.accept(now, a, b, &frames[0]), None);
        assert_eq!(
            receiver.accept(now + Duration::from_secs(2), a, b, &frames[1]),
            None
        );
    }

    #[test]
    fn incomplete_fragments_are_bounded_and_freed_after_expiry() {
        let a = Ipv4Addr::new(10, 5, 0, 2);
        let b = Ipv4Addr::new(10, 5, 0, 3);
        let now = Instant::now();
        let mut receiver = Receiver::default();
        let mut wire = vec![0; MAX_DATAGRAM_SIZE];
        wire[0] = 4;
        for sequence in 0..40 {
            let first = frames(a, b, sequence, &wire).next().unwrap();
            assert_eq!(receiver.accept(now, a, b, &first), None);
        }
        assert_eq!(receiver.0.len(), 32);
        receiver.expire(now + Duration::from_secs(2));
        assert!(receiver.0.is_empty());
    }
}
