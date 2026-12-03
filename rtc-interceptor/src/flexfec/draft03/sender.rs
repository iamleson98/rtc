//! Send-side FlexFEC draft-03: protects outgoing media with repair packets.

use super::encoder::FlexFec03Encoder;
use crate::Interceptor;
use crate::flexfec::coverage::MAX_MEDIA_PACKETS;
use crate::stream_info::StreamInfo;
use crate::twcc::stream_supports_twcc;
use crate::{AttributedPacket, Packet, TaggedPacket};
use rtp::extension::transport_cc_extension::TransportCcExtension;
use sansio::Protocol;
use shared::error::Error;
use shared::hash::FastMap;
use shared::marshal::Marshal;
use shared::marshal::MarshalSize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Media packets gathered before a repair block is produced.
pub const DEFAULT_NUM_MEDIA_PACKETS: u32 = 5;

/// Repair packets produced per block.
pub const DEFAULT_NUM_FEC_PACKETS: u32 = 2;

/// How much repair one media stream gets while it is protected at run time.
///
/// A block ends when it holds `block` media packets or at the end of a frame (the RTP marker bit),
/// whichever comes first. A full block produces `repair` repair packets; a block cut short by a
/// frame end of `k` packets produces `round(k * repair / block)` (a half rounds up), never more than
/// `k`, and none when that rounds to zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    /// Most media packets in one block.
    pub block: u32,
    /// Repair packets for a full block.
    pub repair: u32,
}

impl Protection {
    /// Media packets at which a block is full.
    fn full(&self) -> u32 {
        self.block.clamp(1, MAX_MEDIA_PACKETS)
    }

    /// Repair packets for a block of `media` packets.
    fn repair_for(&self, media: u32) -> u32 {
        let block = self.full();
        if media >= block {
            return self.repair;
        }
        ((2 * media * self.repair + block) / (2 * block)).min(media)
    }
}

#[derive(Default)]
struct ProtectionState {
    levels: Mutex<FastMap<u32, Protection>>,
    /// Media SSRCs the interceptor has bound with a repair stream of their own.
    bound: Mutex<Vec<u32>>,
    repair_packets: AtomicU64,
    repair_bytes: AtomicU64,
}

/// A shared, run-time control of how much each media stream is protected.
///
/// The application keeps a clone and calls [`set`](Self::set) as the path changes; the interceptor
/// built with [`FlexFec03SendBuilder::with_protection`] reads it. A stream with no level set sends
/// no repair. A level change takes effect at the next block; switching a stream off drops its
/// partial block.
#[derive(Clone, Default)]
pub struct FlexFecProtection {
    state: Arc<ProtectionState>,
}

impl FlexFecProtection {
    /// A handle with every stream off.
    pub fn new() -> Self {
        Self::default()
    }

    /// Protect the stream with SSRC `media_ssrc` at `protection`, or switch it off with `None`.
    pub fn set(&self, media_ssrc: u32, protection: Option<Protection>) {
        let mut levels = self.state.levels.lock().unwrap_or_else(|e| e.into_inner());
        match protection {
            Some(protection) => {
                levels.insert(media_ssrc, protection);
            }
            None => {
                levels.remove(&media_ssrc);
            }
        }
    }

    /// The level currently set for `media_ssrc`.
    pub fn get(&self, media_ssrc: u32) -> Option<Protection> {
        let levels = self.state.levels.lock().unwrap_or_else(|e| e.into_inner());
        levels.get(&media_ssrc).copied()
    }

    /// Whether the interceptor protects `media_ssrc`: it was bound with a repair SSRC and payload
    /// type, which a peer that did not negotiate FlexFEC never gets.
    pub fn is_bound(&self, media_ssrc: u32) -> bool {
        let bound = self.state.bound.lock().unwrap_or_else(|e| e.into_inner());
        bound.contains(&media_ssrc)
    }

    /// Repair packets and bytes (RTP header and payload) produced so far through this handle.
    pub fn repair_sent(&self) -> (u64, u64) {
        (
            self.state.repair_packets.load(Ordering::Relaxed),
            self.state.repair_bytes.load(Ordering::Relaxed),
        )
    }

    fn count(&self, repair: &[rtp::Packet]) {
        let bytes: usize = repair.iter().map(|p| p.marshal_size()).sum();
        self.state
            .repair_packets
            .fetch_add(repair.len() as u64, Ordering::Relaxed);
        self.state
            .repair_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// Builder for [`FlexFec03SendInterceptor`].
///
/// # Example
///
/// ```
/// use rtc_interceptor::{Slot, FlexFec03SendBuilder, Registry};
///
/// let chain = Registry::new()
///     .with(Slot::FecEncoder, FlexFec03SendBuilder::new().with_num_fec_packets(1).build())
///     .build();
/// ```
pub struct FlexFec03SendBuilder {
    num_media_packets: u32,
    num_fec_packets: u32,
    protection: Option<FlexFecProtection>,
}

impl Default for FlexFec03SendBuilder {
    fn default() -> Self {
        Self {
            num_media_packets: DEFAULT_NUM_MEDIA_PACKETS,
            num_fec_packets: DEFAULT_NUM_FEC_PACKETS,
            protection: None,
        }
    }
}

impl FlexFec03SendBuilder {
    /// Create a builder with the default block shape.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many media packets one repair block protects.
    ///
    /// Larger blocks cost less bandwidth per protected packet and recover later, since the block
    /// is only sent once it is full.
    pub fn with_num_media_packets(mut self, num_media_packets: u32) -> Self {
        self.num_media_packets = num_media_packets;
        self
    }

    /// How many repair packets each block produces.
    ///
    /// This is what the block can survive: *n* repair packets recover up to *n* losses, spread
    /// across the block by the interleaving.
    pub fn with_num_fec_packets(mut self, num_fec_packets: u32) -> Self {
        self.num_fec_packets = num_fec_packets;
        self
    }

    /// Control protection at run time instead of with a fixed block shape.
    ///
    /// With a handle, a bound stream sends no repair until a level is set for its media SSRC, and
    /// `with_num_media_packets` / `with_num_fec_packets` no longer apply. A block also ends at the
    /// end of a frame (marker bit); a packet that is not newer than the last one protected (a late
    /// arrival) passes through unprotected without disturbing the block; and a forward gap ends the
    /// block as a partial one and starts a new block at the packet.
    pub fn with_protection(mut self, protection: FlexFecProtection) -> Self {
        self.protection = Some(protection);
        self
    }

    /// Build the interceptor.
    pub fn build(self) -> FlexFec03SendInterceptor {
        FlexFec03SendInterceptor::new(
            self.num_media_packets,
            self.num_fec_packets,
            self.protection,
        )
    }
}

/// One protected media stream.
struct ProtectedStream {
    encoder: FlexFec03Encoder,
    /// Media packets awaiting a full block.
    block: Vec<rtp::Packet>,
    /// Run-time mode only: the level the current block was started under.
    active: Option<Protection>,
    /// Run-time mode only: the newest sequence number protected so far.
    last: Option<u16>,
    /// The id of the transport-wide sequence number extension, when the stream carries one.
    transport_cc: Option<u8>,
}

impl ProtectedStream {
    /// Encode what the block holds and start a new one.
    fn finish_block(&mut self) -> Vec<rtp::Packet> {
        let repair = self
            .active
            .map(|level| level.repair_for(self.block.len() as u32))
            .unwrap_or(0);
        let packets = self.encoder.encode(&self.block, repair);
        self.block.clear();
        packets
    }

    /// One packet under run-time control. Returns the repair packets to send before the packet (for
    /// a block a gap ended) and after it, or `None` when the packet passes through unprotected.
    fn protect(
        &mut self,
        packet: &rtp::Packet,
        level: Option<Protection>,
    ) -> Option<(Vec<rtp::Packet>, Vec<rtp::Packet>)> {
        let Some(level) = level else {
            self.block.clear();
            self.active = None;
            self.last = None;
            return None;
        };

        let sequence_number = packet.header.sequence_number;
        let mut before = Vec::new();
        if let Some(last) = self.last {
            let ahead = sequence_number.wrapping_sub(last);
            if ahead == 0 || ahead >= 0x8000 {
                return None;
            }
            if ahead > 1 && !self.block.is_empty() {
                before = self.finish_block();
            }
        }
        if self.block.is_empty() {
            self.active = Some(level);
        }
        self.last = Some(sequence_number);
        self.block.push(packet.clone());

        let full = self.active.map_or(1, |active| active.full());
        let after = if packet.header.marker || self.block.len() as u32 >= full {
            self.finish_block()
        } else {
            Vec::new()
        };
        Some((before, after))
    }
}

/// Produces FlexFEC draft-03 repair packets for outgoing media.
///
/// Binds only when the stream carries both a FEC SSRC and a FEC payload type: a repair stream
/// needs its own SSRC to send on and its own payload type to be recognised by, and half an
/// association is not usable. Those come from the negotiated `a=ssrc-group:FEC-FR`.
pub struct FlexFec03SendInterceptor {
    num_media_packets: u32,
    num_fec_packets: u32,
    protection: Option<FlexFecProtection>,
    /// Keyed by the **media** SSRC being protected.
    streams: FastMap<u32, ProtectedStream>,
    /// Repair packets the encoder produced, waiting to join the belt.
    /// Inbound packets ready for the next interceptor.
    read_queue: VecDeque<TaggedPacket>,
    /// Outbound packets ready for the next interceptor: what passed through, plus
    /// anything this one generated.
    write_queue: VecDeque<TaggedPacket>,
}

impl FlexFec03SendInterceptor {
    fn new(
        num_media_packets: u32,
        num_fec_packets: u32,
        protection: Option<FlexFecProtection>,
    ) -> Self {
        Self {
            protection,
            read_queue: VecDeque::new(),
            write_queue: VecDeque::new(),
            num_media_packets: num_media_packets.max(1),
            num_fec_packets,
            streams: FastMap::default(),
        }
    }

    /// The media SSRCs currently being protected.
    pub fn protected_streams(&self) -> impl Iterator<Item = u32> + '_ {
        self.streams.keys().copied()
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for FlexFec03SendInterceptor {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, mut msg: TaggedPacket) -> Result<(), Self::Error> {
        let now = msg.now;
        let transport = msg.transport;
        let Packet::Rtp(rtp_packet) = &mut msg.message.packet else {
            self.write_queue.push_back(msg);
            return Ok(());
        };

        let ssrc = rtp_packet.header.ssrc;
        let Some(stream) = self.streams.get_mut(&ssrc) else {
            self.write_queue.push_back(msg);
            return Ok(());
        };

        // A repair packet covers everything after the fixed header, the header extensions
        // included, and a receiver rebuilds a lost packet from the bytes the others arrived with.
        // The transport-wide sequence number is written further down the chain, after this: a
        // packet protected without it would leave longer than it was protected, and every packet
        // rebuilt from it would be shifted into garbage. It is reserved here with the length it
        // will have, so the sender below only overwrites its value; a rebuilt packet carries a
        // wrong number, which a receiver does not use, and the right payload.
        let protecting = match &self.protection {
            None => true,
            Some(handle) => handle.get(ssrc).is_some(),
        };
        if protecting && let Some(id) = stream.transport_cc {
            let placeholder = TransportCcExtension {
                transport_sequence: 0,
            };
            if let Ok(data) = placeholder.marshal() {
                let _ = rtp_packet.header.set_extension(id, data.freeze());
            }
        }
        let rtp_packet = &*rtp_packet;

        let mut before = Vec::new();
        let repair_packets = match &self.protection {
            None => {
                stream.block.push(rtp_packet.clone());
                if stream.block.len() as u32 >= self.num_media_packets {
                    let repair = stream.encoder.encode(&stream.block, self.num_fec_packets);
                    // Cleared either way: a block the encoder refused — a gap, or one longer than the
                    // masks describe — must not be retried packet by packet as more arrive.
                    stream.block.clear();
                    repair
                } else {
                    Vec::new()
                }
            }
            Some(handle) => {
                let Some((first, after)) = stream.protect(rtp_packet, handle.get(ssrc)) else {
                    self.write_queue.push_back(msg);
                    return Ok(());
                };
                handle.count(&first);
                handle.count(&after);
                before = first;
                after
            }
        };

        // A block a gap ended is repaired before the packet that revealed the gap.
        // The media packet goes out first otherwise; the repair packets protect what has left.
        let repair_belt = |packet| TaggedPacket {
            now,
            transport,
            // Queued for `poll_write`, which puts them back on the belt: a repair packet is a real
            // outgoing RTP packet and still needs every interceptor ahead — a transport-wide sequence
            // number, the pacer, and a place in the send history congestion control reads.
            message: AttributedPacket::new(Packet::Rtp(packet)),
        };
        self.write_queue.extend(before.into_iter().map(repair_belt));
        self.write_queue.push_back(msg);
        self.write_queue
            .extend(repair_packets.into_iter().map(repair_belt));
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write_queue.pop_front()
    }

    fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        None
    }
}

impl Interceptor for FlexFec03SendInterceptor {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        // The gate FEC-PRE-01 exists to open. Both halves or neither: an SSRC with no payload
        // type has nothing to mark its packets with, and a payload type with no SSRC has nowhere
        // to send them.
        if let (Some(ssrc_fec), Some(payload_type_fec)) = (info.ssrc_fec, info.payload_type_fec) {
            if let Some(handle) = &self.protection {
                let mut bound = handle.state.bound.lock().unwrap_or_else(|e| e.into_inner());
                if !bound.contains(&info.ssrc) {
                    bound.push(info.ssrc);
                }
            }
            self.streams.insert(
                info.ssrc,
                ProtectedStream {
                    encoder: FlexFec03Encoder::new(payload_type_fec, ssrc_fec),
                    block: Vec::new(),
                    active: None,
                    last: None,
                    transport_cc: stream_supports_twcc(info),
                },
            );
        }
    }

    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        // Any partly-filled block goes with it: those packets have already been sent unprotected,
        // and a repair packet for a stream that has stopped has nothing left to repair.
        self.streams.remove(&info.ssrc);
        if let Some(handle) = &self.protection {
            let mut bound = handle.state.bound.lock().unwrap_or_else(|e| e.into_inner());
            bound.retain(|ssrc| *ssrc != info.ssrc);
        }
    }

    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}

    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}
