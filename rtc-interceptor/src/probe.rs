//! What congestion control and the pacer say to each other about bandwidth probing, and the
//! application's part in it.
//!
//! A probe is a short, tight burst of packets sent faster than the current estimate, whose arrival
//! spacing shows how much the path can really carry. Three parties take part, and none of them can
//! call another directly in a chain that only passes packets:
//!
//! ```text
//! Gcc ── ProbeRequest ──▶ pacer ── packets tagged ProbeInfo ──▶ wire ──▶ remote
//!  ▲                                                                       │
//!  └──────────────── PacketReport { probe: Some(..) } ◀── feedback ◀───────┘
//! ```
//!
//! The request rides the read leg as [`Attribute::ProbeRequested`](crate::Attribute), the cluster
//! each packet belongs to rides the write leg as [`Attribute::Probe`](crate::Attribute), and the
//! feedback resolves it back onto the [`PacketReport`](crate::PacketReport).

use crate::packet::{Attribute, AttributedPacket};
use std::time::Instant;

/// Packets a probe cluster sends at least.
pub(crate) const PROBE_MIN_PACKETS: u32 = 5;

/// How long, at least, a probe cluster lasts at its rate. Shorter would not tell the path's rate
/// from a burst's.
pub(crate) const PROBE_MIN_DURATION: std::time::Duration = std::time::Duration::from_millis(15);

/// A request that a burst be sent at a given rate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProbeRequest {
    /// Names the cluster, so its feedback can be told from every other's.
    pub cluster_id: u32,
    /// The rate to send the burst at, in bits per second.
    pub bits_per_second: f64,
}

/// Which probe cluster a packet was sent in, and what the cluster promised to send.
///
/// The promised size is carried on every packet because the estimator that reads the feedback
/// cannot otherwise know whether it has seen a whole cluster or a part of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeInfo {
    /// The cluster this packet was sent in.
    pub cluster_id: u32,
    /// Packets the cluster was to send at least.
    pub min_packets: u32,
    /// Bytes the cluster was to send at least.
    pub min_bytes: usize,
}

/// Where a pacer gets packets that carry no media, when a probe needs more than the media supplies.
///
/// A sender that offers 250 kb/s cannot probe 2 Mb/s with what it has, and cannot know the path
/// would carry more without trying. The application chooses what to send instead because only it
/// knows what is acceptable on its connection: a resend of something the far end may still want, or
/// padding on a stream negotiated for the purpose. The pacer asks, sends what it is given, and
/// meters it — it never invents bytes of its own.
///
/// Without a source the pacer does not probe at all, and sends nothing but what the application
/// wrote.
pub trait PaddingSource: Send + Sync {
    /// One packet of at most `bytes` bytes on the wire (header included), or `None` if there is
    /// nothing suitable to send.
    ///
    /// The packet must belong to a stream the chain has bound, or congestion control cannot see it
    /// and the probe cannot be measured. Asked repeatedly while a probe runs, each time for the
    /// part of a slot that media did not fill.
    fn padding(&mut self, bytes: usize, now: Instant) -> Option<rtp::Packet>;
}

/// A source that never has anything to send. What a pacer without padding amounts to.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPadding;

impl PaddingSource for NoPadding {
    fn padding(&mut self, _bytes: usize, _now: Instant) -> Option<rtp::Packet> {
        None
    }
}

/// The probe cluster `packet` was sent in, if the pacer put it in one.
pub(crate) fn probe_of(packet: &AttributedPacket) -> Option<ProbeInfo> {
    packet
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::Probe(info) => Some(*info),
            _ => None,
        })
}
