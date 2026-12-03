//! Run-time FlexFEC protection: blocks that end at a frame, late and gapped input, level changes,
//! and what the decoder in this crate can recover from what the sender emits.

use rtc_interceptor::{
    AttributedPacket, FlexFec03Decoder, FlexFec03SendBuilder, FlexFecProtection, Interceptor,
    Packet, Protection, RTPHeaderExtension, Registry, Slot, StreamInfo, TaggedPacket,
    TwccSenderBuilder,
};
use sansio::Protocol;
use shared::TransportContext;
use std::time::Instant;

const MEDIA_SSRC: u32 = 1000;
const REPAIR_SSRC: u32 = 2000;

struct Rig {
    chain: Box<dyn Interceptor>,
    handle: FlexFecProtection,
    epoch: Instant,
}

impl Rig {
    fn new() -> Self {
        let handle = FlexFecProtection::new();
        let chain = Registry::new()
            .with(
                Slot::FecEncoder,
                FlexFec03SendBuilder::new()
                    .with_protection(handle.clone())
                    .build(),
            )
            .build();
        let mut rig = Self {
            chain: Box::new(chain),
            handle,
            epoch: Instant::now(),
        };
        rig.chain.bind_local_stream(&StreamInfo {
            ssrc: MEDIA_SSRC,
            ssrc_fec: Some(REPAIR_SSRC),
            payload_type: 96,
            payload_type_fec: Some(100),
            clock_rate: 90_000,
            ..Default::default()
        });
        rig
    }

    fn level(&self, block: u32, repair: u32) {
        self.handle
            .set(MEDIA_SSRC, Some(Protection { block, repair }));
    }

    /// Everything that reached the wire for one packet written.
    fn send(&mut self, sequence_number: u16, marker: bool) -> Vec<rtp::Packet> {
        self.chain
            .handle_write(TaggedPacket {
                now: self.epoch,
                transport: TransportContext::default(),
                message: AttributedPacket::new(Packet::Rtp(media(sequence_number, marker))),
            })
            .expect("handle_write");
        let mut out = Vec::new();
        while let Some(tagged) = self.chain.poll_write() {
            if let Packet::Rtp(packet) = tagged.message.packet {
                out.push(packet);
            }
        }
        out
    }

    /// Send `first..first+count` in order, the last one ending a frame when `marker_last`.
    fn run(&mut self, first: u16, count: u16, marker_last: bool) -> Vec<rtp::Packet> {
        let mut out = Vec::new();
        for offset in 0..count {
            out.extend(self.send(first + offset, marker_last && offset + 1 == count));
        }
        out
    }
}

fn media(sequence_number: u16, marker: bool) -> rtp::Packet {
    rtp::Packet {
        header: rtp::header::Header {
            version: 2,
            marker,
            payload_type: 96,
            sequence_number,
            timestamp: u32::from(sequence_number) * 3000,
            ssrc: MEDIA_SSRC,
            ..Default::default()
        },
        payload: vec![sequence_number as u8; 3 + usize::from(sequence_number % 5)].into(),
    }
}

fn repair(packets: &[rtp::Packet]) -> usize {
    packets
        .iter()
        .filter(|p| p.header.ssrc == REPAIR_SSRC)
        .count()
}

/// Sequence numbers the decoder rebuilds when the media packets in `lost` never arrive.
fn recovered(sent: &[rtp::Packet], lost: &[u16]) -> Vec<u16> {
    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut out = Vec::new();
    for packet in sent {
        if packet.header.ssrc == MEDIA_SSRC && lost.contains(&packet.header.sequence_number) {
            continue;
        }
        for rebuilt in decoder.decode(packet.clone()) {
            let original = media(rebuilt.header.sequence_number, rebuilt.header.marker);
            assert_eq!(
                original.payload, rebuilt.payload,
                "payload of a rebuilt packet"
            );
            assert_eq!(original.header.timestamp, rebuilt.header.timestamp);
            out.push(rebuilt.header.sequence_number);
        }
    }
    out.sort_unstable();
    out
}

#[test]
fn the_handle_knows_which_streams_were_bound_with_a_repair_stream() {
    let rig = Rig::new();
    assert!(rig.handle.is_bound(MEDIA_SSRC));
    assert!(!rig.handle.is_bound(MEDIA_SSRC + 1));
    let mut rig = rig;
    rig.chain.unbind_local_stream(&StreamInfo {
        ssrc: MEDIA_SSRC,
        ..Default::default()
    });
    assert!(!rig.handle.is_bound(MEDIA_SSRC));
}

#[test]
fn nothing_is_protected_until_a_level_is_set() {
    let mut rig = Rig::new();
    let sent = rig.run(1, 20, true);
    assert_eq!(20, sent.len());
    assert_eq!(0, repair(&sent));

    rig.level(4, 1);
    rig.handle.set(MEDIA_SSRC, None);
    let sent = rig.run(21, 8, false);
    assert_eq!(0, repair(&sent), "off again means no repair");
    assert_eq!((0, 0), rig.handle.repair_sent());
}

#[test]
fn a_frame_end_cuts_the_block_and_scales_the_repair() {
    // block 8, repair 2: k media packets get round(k * 2 / 8), a half rounding up.
    let expected = [0, 1, 1, 1, 1, 2, 2, 2];
    for (k, want) in (1u16..=8).zip(expected) {
        let mut rig = Rig::new();
        rig.level(8, 2);
        let sent = rig.run(100, k, true);
        assert_eq!(usize::from(k) + want, sent.len(), "k = {k}");
        assert_eq!(want, repair(&sent), "k = {k}");
        if want > 0 {
            assert_eq!(vec![100], recovered(&sent, &[100]), "k = {k}: first lost");
            assert_eq!(
                vec![99 + k],
                recovered(&sent, &[99 + k]),
                "k = {k}: last lost"
            );
        }
    }
}

#[test]
fn a_cut_block_never_gets_more_repair_than_packets() {
    let mut rig = Rig::new();
    rig.level(4, 4);
    let sent = rig.run(1, 2, true);
    assert_eq!(2, repair(&sent));
    assert_eq!(vec![1, 2], recovered(&sent, &[1, 2]));
}

#[test]
fn one_repair_packet_recovers_one_loss_per_block() {
    let mut rig = Rig::new();
    rig.level(10, 1);
    let sent = rig.run(1, 10, false);
    assert_eq!(1, repair(&sent));
    for lost in 1..=10u16 {
        assert_eq!(vec![lost], recovered(&sent, &[lost]), "lost {lost}");
    }
    assert!(
        recovered(&sent, &[3, 4]).is_empty(),
        "two losses are beyond one repair"
    );
}

#[test]
fn two_interleaved_repair_packets_recover_one_loss_in_each_half() {
    let mut rig = Rig::new();
    rig.level(10, 2);
    let sent = rig.run(1, 10, false);
    assert_eq!(2, repair(&sent));
    for lost in 1..=10u16 {
        assert_eq!(vec![lost], recovered(&sent, &[lost]), "lost {lost}");
    }
    // Neighbours sit in different halves, so a short burst is covered.
    assert_eq!(vec![4, 5], recovered(&sent, &[4, 5]));
    assert_eq!(vec![9, 10], recovered(&sent, &[9, 10]));
    // Two in the same half are not.
    assert!(recovered(&sent, &[3, 5]).is_empty());
}

#[test]
fn a_late_packet_passes_through_and_leaves_the_block_alone() {
    let mut rig = Rig::new();
    rig.level(6, 1);
    let mut sent = rig.run(1, 3, false);
    let late = rig.send(2, false);
    assert_eq!(1, late.len(), "the late packet goes out once, unprotected");
    assert_eq!(2, late[0].header.sequence_number);
    sent.extend(late);
    let same = rig.send(3, false);
    assert_eq!(1, same.len());
    sent.extend(same);
    sent.extend(rig.run(4, 3, false));

    assert_eq!(1, repair(&sent), "the block still completed at six");
    assert_eq!(vec![3], recovered(&sent, &[3]));
}

#[test]
fn a_gap_ends_the_block_and_starts_a_new_one() {
    let mut rig = Rig::new();
    rig.level(8, 2);
    let mut sent = rig.run(1, 4, false);
    assert_eq!(0, repair(&sent));

    let at_gap = rig.send(20, false);
    let kinds: Vec<u32> = at_gap.iter().map(|p| p.header.ssrc).collect();
    assert_eq!(
        vec![REPAIR_SSRC, MEDIA_SSRC],
        kinds,
        "the cut block is repaired, then the packet that revealed the gap goes out"
    );
    sent.extend(at_gap);
    assert_eq!(vec![2], recovered(&sent, &[2]));

    // The packet at the gap opened a new block, which completes normally.
    sent.extend(rig.run(21, 7, false));
    assert_eq!(1 + 2, repair(&sent));
    assert_eq!(vec![22], recovered(&sent, &[22]));
}

#[test]
fn a_level_change_waits_for_the_next_block() {
    let mut rig = Rig::new();
    rig.level(4, 1);
    let mut sent = rig.run(1, 2, false);
    rig.level(4, 2);
    sent.extend(rig.run(3, 2, false));
    assert_eq!(
        1,
        repair(&sent),
        "the open block kept the level it started under"
    );

    let next = rig.run(5, 4, false);
    assert_eq!(2, repair(&next), "the next block uses the new level");
}

#[test]
fn switching_off_drops_the_partial_block() {
    let mut rig = Rig::new();
    rig.level(4, 1);
    let mut sent = rig.run(1, 2, false);
    rig.handle.set(MEDIA_SSRC, None);
    sent.extend(rig.run(3, 2, true));
    assert_eq!(0, repair(&sent));

    rig.level(4, 1);
    let next = rig.run(5, 4, false);
    assert_eq!(
        1,
        repair(&next),
        "a fresh block, unaffected by the dropped one"
    );
    assert_eq!(vec![6], recovered(&next, &[6]));
}

#[test]
fn the_handle_counts_what_was_emitted() {
    let mut rig = Rig::new();
    rig.level(4, 1);
    let sent = rig.run(1, 8, false);
    let (packets, bytes) = rig.handle.repair_sent();
    assert_eq!(2, packets);
    let on_wire: usize = sent
        .iter()
        .filter(|p| p.header.ssrc == REPAIR_SSRC)
        .map(shared::marshal::MarshalSize::marshal_size)
        .sum();
    assert_eq!(on_wire as u64, bytes);
}

#[test]
fn a_packet_numbered_for_transport_feedback_after_it_was_protected_is_rebuilt_whole() {
    // The transport-wide sequence number is written below the encoder, on the way to the wire.
    let handle = FlexFecProtection::new();
    let mut chain = Registry::new()
        .with(
            Slot::FecEncoder,
            FlexFec03SendBuilder::new()
                .with_protection(handle.clone())
                .build(),
        )
        .with(Slot::TwccSender, TwccSenderBuilder::new().build())
        .build();
    let info = |ssrc, ssrc_fec| StreamInfo {
        ssrc,
        ssrc_fec,
        payload_type: 96,
        payload_type_fec: Some(100),
        clock_rate: 90_000,
        rtp_header_extensions: vec![RTPHeaderExtension {
            uri: "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"
                .to_owned(),
            id: 3,
        }],
        ..Default::default()
    };
    chain.bind_local_stream(&info(MEDIA_SSRC, Some(REPAIR_SSRC)));
    chain.bind_local_stream(&info(REPAIR_SSRC, None));
    handle.set(
        MEDIA_SSRC,
        Some(Protection {
            block: 4,
            repair: 1,
        }),
    );

    let epoch = Instant::now();
    let mut wire = Vec::new();
    for sequence_number in 10..14u16 {
        chain
            .handle_write(TaggedPacket {
                now: epoch,
                transport: TransportContext::default(),
                message: AttributedPacket::new(Packet::Rtp(media(sequence_number, false))),
            })
            .expect("handle_write");
        while let Some(tagged) = chain.poll_write() {
            if let Packet::Rtp(packet) = tagged.message.packet {
                wire.push(packet);
            }
        }
    }
    assert!(
        wire.iter().all(|p| p.header.get_extension(3).is_some()),
        "every packet leaves numbered"
    );
    assert_eq!(repair(&wire), 1);
    for lost in 10..14u16 {
        assert_eq!(recovered(&wire, &[lost]), vec![lost], "loss of {lost}");
    }
}
