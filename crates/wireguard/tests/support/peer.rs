use gotatun::{
    noise::{Tunn, TunnResult, index_table::IndexTable, rate_limiter::RateLimiter},
    packet::Packet,
    x25519::{PublicKey, StaticSecret},
};
use std::{net::SocketAddr, sync::Arc};
use wgfeel_wireguard::{ContextId, PeerId};

pub(super) struct TestPeer {
    pub context: ContextId,
    pub peer: PeerId,
    pub address: SocketAddr,
    pub engine: Tunn,
    limiter: Arc<RateLimiter>,
}

impl TestPeer {
    pub fn with_keys(
        context: ContextId,
        peer: PeerId,
        host: u8,
        private: [u8; 32],
        remote: [u8; 32],
        psk: Option<[u8; 32]>,
    ) -> Self {
        let secret = StaticSecret::from(private);
        let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&secret), 100));
        Self {
            context,
            peer,
            address: SocketAddr::from(([198, 51, 100, host], 40000 + u16::from(host))),
            engine: Tunn::new(
                secret,
                PublicKey::from(remote),
                psk,
                None,
                IndexTable::from_os_rng(),
                Arc::clone(&limiter),
            ),
            limiter,
        }
    }
    pub fn initiate(&mut self) -> Vec<u8> {
        self.engine
            .format_handshake_initiation(false)
            .unwrap()
            .into_bytes()
            .as_ref()
            .to_vec()
    }
    pub fn encrypt(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.engine
            .encapsulate_with_session(Packet::copy_from(bytes))
            .unwrap()
            .into_bytes()
            .as_ref()
            .to_vec()
    }
    pub fn receive(&mut self, source: SocketAddr, bytes: &[u8]) -> TunnResult {
        self.limiter.try_reset_count();
        let packet = self
            .limiter
            .verify_packet(source, Packet::copy_from(bytes))
            .unwrap();
        self.engine.handle_incoming_packet(packet)
    }
    pub fn assert_plaintext(&mut self, source: SocketAddr, encrypted: &[u8], expected: &[u8]) {
        let TunnResult::WriteToTunnel(packet) = self.receive(source, encrypted) else {
            panic!("destination did not authenticate forwarded bytes");
        };
        assert!(packet.as_ref().len() >= expected.len());
        assert!(packet.as_ref().len() - expected.len() <= 15);
        assert_eq!(&packet.as_ref()[..expected.len()], expected);
        assert!(
            packet.as_ref()[expected.len()..]
                .iter()
                .all(|byte| *byte == 0)
        );
    }
}
