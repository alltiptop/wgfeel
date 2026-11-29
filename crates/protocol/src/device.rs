//! Bounded in-memory IP packet queues for the control and DNS interfaces.
use smoltcp::{phy, time::Instant};
use std::collections::VecDeque;
use zeroize::Zeroizing;

pub const MTU: usize = 1280;
pub const MAX_PACKET_QUEUE: usize = 16;

#[derive(Default)]
pub struct PacketDevice {
    ingress: VecDeque<Zeroizing<Vec<u8>>>,
    egress: VecDeque<Zeroizing<Vec<u8>>>,
}

impl PacketDevice {
    /// Copy a packet if both the packet and the queue fit their bounds.
    #[must_use]
    pub fn enqueue(&mut self, frame: &[u8]) -> bool {
        if frame.len() > MTU || self.ingress.len() >= MAX_PACKET_QUEUE {
            return false;
        }
        self.ingress.push_back(Zeroizing::new(frame.to_vec()));
        true
    }

    pub fn next_packet(&self) -> Option<&[u8]> {
        self.egress.front().map(|bytes| bytes.as_slice())
    }

    pub fn take_packet(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.egress.pop_front()
    }

    pub(crate) fn clear(&mut self) {
        self.ingress.clear();
        self.egress.clear();
    }
}

pub struct RxToken(Zeroizing<Vec<u8>>);
pub struct TxToken<'a>(&'a mut VecDeque<Zeroizing<Vec<u8>>>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = Zeroizing::new(vec![0; len]);
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl phy::Device for PacketDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken, TxToken<'_>)> {
        if self.egress.len() >= MAX_PACKET_QUEUE {
            return None;
        }
        Some((
            RxToken(self.ingress.pop_front()?),
            TxToken(&mut self.egress),
        ))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        (self.egress.len() < MAX_PACKET_QUEUE).then_some(TxToken(&mut self.egress))
    }

    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut caps = phy::DeviceCapabilities::default();
        caps.medium = phy::Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(MAX_PACKET_QUEUE);
        caps
    }
}
