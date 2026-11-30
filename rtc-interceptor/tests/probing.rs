//! Probing, from the pacer's schedule to the estimate it produces.
//!
//! A probe is a measurement, so these tests measure: what a cluster looks like when it reaches the
//! far end of a simulated path, and what a sender's target does once the probes it asked for have
//! been answered. Everything is driven by explicit instants on the path simulator, so a run is a
//! pure function of its inputs.

mod path_simulator;

use path_simulator::{Path, PathProfile, twcc_feedback_on_clock};
use rtc_interceptor::{
    Attribute, AttributedPacket, BandwidthEstimator, CongestionControlBuilder, EstimatorStats,
    GCC_MAX_BITRATE, GCC_MIN_BITRATE, Gcc, Interceptor, PacerBuilder, Packet, PacketReport,
    PaddingSource, ProbeInfo, ProbeRequest, RTCPFeedback, RTPHeaderExtension, Registry, Slot,
    StreamInfo, TaggedPacket, TwccSenderBuilder,
};
use sansio::Protocol;
use shared::TransportContext;
use shared::marshal::{MarshalSize, Unmarshal};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TRANSPORT_CC_URI: &str =
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";
const MEDIA_SSRC: u32 = 0x00C0_FFEE;
const PADDING_SSRC: u32 = 0x00BA_DA55;
const AUDIO_SSRC: u32 = 0x00AD_10AD;
/// A media packet on the wire: 1 188 bytes of payload and the 12-byte header.
const MEDIA_BYTES: usize = 1_200;
/// 1 200 bytes every 38.4 ms is 250 kb/s.
const MEDIA_GAP: Duration = Duration::from_micros(38_400);
const FEEDBACK_INTERVAL: Duration = Duration::from_millis(100);

fn stream(ssrc: u32, mime_type: &str, payload_type: u8) -> StreamInfo {
    StreamInfo {
        ssrc,
        clock_rate: 90_000,
        mime_type: mime_type.to_owned(),
        payload_type,
        rtcp_feedback: vec![RTCPFeedback {
            typ: "transport-cc".to_owned(),
            parameter: String::new(),
        }],
        rtp_header_extensions: vec![RTPHeaderExtension {
            uri: TRANSPORT_CC_URI.to_owned(),
            id: 5,
        }],
        ..Default::default()
    }
}

fn rtp(now: Instant, ssrc: u32, sequence_number: u16, bytes: usize) -> TaggedPacket {
    TaggedPacket {
        now,
        transport: TransportContext::default(),
        message: AttributedPacket::new(Packet::Rtp(rtp::Packet {
            header: rtp::header::Header {
                version: 2,
                payload_type: 96,
                sequence_number,
                timestamp: u32::from(sequence_number) * 3_000,
                ssrc,
                ..Default::default()
            },
            payload: vec![0xC0; bytes - 12].into(),
            ..Default::default()
        })),
    }
}

/// An empty RTCP packet carrying one probe request, as congestion control sends it.
fn request(now: Instant, cluster_id: u32, bits_per_second: f64) -> TaggedPacket {
    TaggedPacket {
        now,
        transport: TransportContext::default(),
        message: AttributedPacket::new(Packet::Rtcp(Vec::new())).with(Attribute::ProbeRequested(
            ProbeRequest {
                cluster_id,
                bits_per_second,
            },
        )),
    }
}

/// What an application would supply: packets of whatever size is asked for, up to an MTU.
struct Padding {
    sequence_number: u16,
}

impl Padding {
    fn new() -> Self {
        Self { sequence_number: 0 }
    }
}

impl PaddingSource for Padding {
    fn padding(&mut self, bytes: usize, now: Instant) -> Option<rtp::Packet> {
        if bytes < 100 {
            return None;
        }
        let packet = rtp(
            now,
            PADDING_SSRC,
            self.sequence_number,
            bytes.min(MEDIA_BYTES),
        );
        self.sequence_number = self.sequence_number.wrapping_add(1);
        match packet.message.packet {
            Packet::Rtp(packet) => Some(packet),
            _ => unreachable!("built as RTP"),
        }
    }
}

/// The transport-wide sequence number the TWCC sender wrote into a released packet.
fn twcc_sequence_number_of(packet: &TaggedPacket) -> Option<u16> {
    let Packet::Rtp(ref rtp_packet) = packet.message.packet else {
        return None;
    };
    let mut extension = rtp_packet.header.get_extension(5)?;
    rtp::extension::transport_cc_extension::TransportCcExtension::unmarshal(&mut extension)
        .ok()
        .map(|extension| extension.transport_sequence)
}

fn is_probe(packet: &TaggedPacket) -> bool {
    packet.message.has(&Attribute::Probe(ProbeInfo {
        cluster_id: 0,
        min_packets: 0,
        min_bytes: 0,
    }))
}

// ---------------------------------------------------------------------------------------------
// The pacer's schedule
// ---------------------------------------------------------------------------------------------

/// Run one probe cluster at `bits_per_second` through a pacer with padding, onto a 20 Mb/s path.
/// Returns the instants and sizes of what was sent and the arrivals at the far end.
fn probe_alone(bits_per_second: f64) -> (Vec<(Instant, usize)>, Vec<(Instant, usize)>) {
    let epoch = Instant::now();
    let mut pacer = PacerBuilder::new()
        .with_padding_source(Padding::new())
        .build();
    // Padding goes where the traffic goes, so something has to have been written first.
    pacer
        .handle_write(rtp(epoch, MEDIA_SSRC, 0, MEDIA_BYTES))
        .expect("write");
    pacer.poll_write().expect("the media leaves at once");
    pacer
        .handle_read(request(epoch, 1, bits_per_second))
        .expect("read");

    let mut path = Path::new(PathProfile::fast_link(), epoch);
    let mut sent = Vec::new();
    let mut sizes = HashMap::new();
    let mut guard = 0;
    while let Some(due) = pacer.poll_timeout() {
        guard += 1;
        assert!(guard < 1_000, "the cluster never ended");
        pacer.handle_timeout(due.max(epoch)).expect("timeout");
        while let Some(packet) = pacer.poll_write() {
            let Packet::Rtp(ref rtp_packet) = packet.message.packet else {
                continue;
            };
            assert!(is_probe(&packet), "everything sent was part of the cluster");
            assert!(packet.message.has(&Attribute::Padding));
            let size = rtp_packet.marshal_size();
            let sequence = sent.len() as u16;
            sizes.insert(sequence, size);
            path.offer(packet.now, sequence, (size * 8) as f64);
            sent.push((packet.now, size));
        }
    }

    path.drain_to(epoch + Duration::from_secs(1));
    let arrived = path
        .take_arrivals()
        .into_iter()
        .filter_map(|arrival| Some((arrival.at?, sizes[&arrival.twcc_sequence_number])))
        .collect();
    (sent, arrived)
}

/// **A cluster is at the rate it was asked for.** At least five packets over at least 15 ms, and
/// received at within 10 % of the request — the property a probe is worth anything for.
#[test]
fn a_cluster_arrives_within_ten_percent_of_the_rate_requested() {
    for rate in [900_000.0, 1_800_000.0, 3_600_000.0, 5_000_000.0] {
        let (sent, arrived) = probe_alone(rate);

        assert!(sent.len() >= 5, "{rate}: only {} packets", sent.len());
        assert!(
            sent.iter().all(|&(_, size)| size >= 200),
            "{rate}: a probe packet under 200 bytes"
        );
        let span = sent.last().unwrap().0 - sent[0].0;
        assert!(
            span >= Duration::from_millis(13),
            "{rate}: a cluster over only {span:?}"
        );
        let bytes: usize = sent.iter().map(|&(_, size)| size).sum();
        assert!(
            bytes as f64 * 8.0 >= rate * 0.015 * 0.99,
            "{rate}: only {bytes} bytes, under 15 ms of it"
        );

        // Received: the bytes after the first packet over the time from the first to the last.
        assert_eq!(sent.len(), arrived.len(), "{rate}: the path lost some");
        let first = arrived.first().unwrap();
        let last = arrived.last().unwrap();
        let received = arrived[1..].iter().map(|&(_, size)| size).sum::<usize>() as f64 * 8.0
            / (last.0 - first.0).as_secs_f64();
        assert!(
            (received / rate - 1.0).abs() <= 0.10,
            "{rate}: received at {received}"
        );
        // Sent: likewise, which is what the schedule itself holds to.
        let sent_rate = sent[..sent.len() - 1]
            .iter()
            .map(|&(_, size)| size)
            .sum::<usize>() as f64
            * 8.0
            / span.as_secs_f64();
        assert!(
            (sent_rate / rate - 1.0).abs() <= 0.10,
            "{rate}: sent at {sent_rate}"
        );
    }
}

/// **Audio is never held behind a probe.** It goes out in the call that wrote it, with the instant
/// it was written, ahead of probe packets already released.
#[test]
fn audio_is_not_held_behind_a_probe() {
    let epoch = Instant::now();
    let mut pacer = PacerBuilder::new()
        .with_padding_source(Padding::new())
        .build();
    pacer.bind_local_stream(&stream(AUDIO_SSRC, "audio/opus", 111));
    pacer
        .handle_write(rtp(epoch, AUDIO_SSRC, 6, 100))
        .expect("write");
    pacer.poll_write().expect("the first audio leaves");
    pacer
        .handle_read(request(epoch, 1, 5_000_000.0))
        .expect("read");

    // Mid-cluster: the first slot has been sent and its packets are waiting to leave.
    pacer.handle_timeout(epoch).expect("timeout");
    assert!(pacer.poll_timeout().is_some(), "the cluster is running");
    let written = epoch + Duration::from_micros(500);
    pacer
        .handle_write(rtp(written, AUDIO_SSRC, 7, 100))
        .expect("write");

    let first = pacer.poll_write().expect("something out");
    let Packet::Rtp(ref audio) = first.message.packet else {
        panic!("not RTP");
    };
    assert_eq!(AUDIO_SSRC, audio.header.ssrc, "audio goes first");
    assert_eq!(written, first.now, "and at the instant it was written");
    assert!(!is_probe(&first), "and it is not made part of the probe");
}

/// **With no padding source nothing is sent but what was written**, whatever congestion control
/// asks, and the pacer asks for no wake-up on its account.
#[test]
fn without_a_padding_source_a_request_changes_nothing() {
    let epoch = Instant::now();
    let mut pacer = PacerBuilder::new().build();
    pacer
        .handle_read(request(epoch, 1, 5_000_000.0))
        .expect("read");

    assert_eq!(None, pacer.poll_timeout());
    pacer.handle_timeout(epoch).expect("timeout");
    assert!(pacer.poll_write().is_none(), "no byte that was not written");

    // And media is paced as ever, with no probe tag.
    pacer
        .handle_write(rtp(epoch, MEDIA_SSRC, 1, MEDIA_BYTES))
        .expect("write");
    let sent = pacer.poll_write().expect("the media packet");
    assert!(!is_probe(&sent));
    assert_eq!(None, pacer.poll_timeout());
}

// ---------------------------------------------------------------------------------------------
// The closed loop
// ---------------------------------------------------------------------------------------------

/// A `Gcc` the test can reach after the chain has taken the estimator.
#[derive(Clone)]
struct SharedGcc(Arc<Mutex<Gcc>>);

impl BandwidthEstimator for SharedGcc {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        self.0.lock().unwrap().on_reports(now, reports);
    }
    fn target_bitrate(&self) -> f64 {
        self.0.lock().unwrap().target_bitrate()
    }
    fn on_packet_sent(&mut self, now: Instant, size: usize, padding: bool) {
        self.0.lock().unwrap().on_packet_sent(now, size, padding);
    }
    fn poll_probe(&mut self) -> Option<ProbeRequest> {
        self.0.lock().unwrap().poll_probe()
    }
    fn handle_timeout(&mut self, now: Instant) {
        self.0.lock().unwrap().handle_timeout(now);
    }
    fn poll_timeout(&self) -> Option<Instant> {
        self.0.lock().unwrap().poll_timeout()
    }
    fn stats(&self) -> EstimatorStats {
        self.0.lock().unwrap().stats()
    }
}

struct Outcome {
    /// The target after each report, with the time since the start.
    targets: Vec<(Duration, f64)>,
    /// The longest any packet sat in the bottleneck queue.
    max_queueing: Duration,
    media_bytes: usize,
    padding_bytes: usize,
    probe_packets: usize,
    /// When the first padding went out.
    first_padding: Option<Duration>,
}

/// A sender offering 250 kb/s over `profile` for `seconds`, with Gcc driving a pacer.
fn simulate(profile: PathProfile, seconds: u64, padding: bool, alr_probing: bool) -> Outcome {
    let epoch = Instant::now();
    let gcc = SharedGcc(Arc::new(Mutex::new(Gcc::new(
        300_000.0,
        GCC_MIN_BITRATE,
        GCC_MAX_BITRATE,
    ))));
    gcc.0.lock().unwrap().set_alr_probing(alr_probing);

    let mut pacer = PacerBuilder::new().with_target_bitrate(300_000.0);
    if padding {
        pacer = pacer.with_padding_source(Padding::new());
    }
    let mut chain = Registry::new()
        .with(
            Slot::CongestionControl,
            CongestionControlBuilder::new(gcc.clone()).build(),
        )
        .with(Slot::TwccSender, TwccSenderBuilder::new().build())
        .with(Slot::Pacer, pacer.build())
        .build();
    chain.bind_local_stream(&stream(MEDIA_SSRC, "video/VP8", 96));
    chain.bind_local_stream(&stream(PADDING_SSRC, "video/rtx", 97));

    let return_delay = profile.propagation;
    let mut path = Path::new(profile, epoch);
    let end = epoch + Duration::from_secs(seconds);
    let mut now = epoch;
    let mut next_media = epoch;
    let mut media_sequence = 0u16;
    let mut next_report = epoch + FEEDBACK_INTERVAL;
    let mut feedback: VecDeque<TaggedPacket> = VecDeque::new();
    let mut departures: HashMap<u16, Instant> = HashMap::new();

    let mut outcome = Outcome {
        targets: Vec::new(),
        max_queueing: Duration::ZERO,
        media_bytes: 0,
        padding_bytes: 0,
        probe_packets: 0,
        first_padding: None,
    };

    let mut steps = 0u32;
    loop {
        let mut next = end.min(next_media).min(next_report);
        if let Some(delivery) = feedback.front() {
            next = next.min(delivery.now);
        }
        if let Some(due) = chain.poll_timeout() {
            next = next.min(due);
        }
        now = now.max(next);
        if now >= end {
            break;
        }
        steps += 1;
        assert!(steps < 500_000, "the loop is not advancing");

        if now >= next_media {
            chain
                .handle_write(rtp(now, MEDIA_SSRC, media_sequence, MEDIA_BYTES))
                .expect("write");
            media_sequence = media_sequence.wrapping_add(1);
            next_media += MEDIA_GAP;
        }

        while feedback.front().is_some_and(|packet| packet.now <= now) {
            chain
                .handle_read(feedback.pop_front().unwrap())
                .expect("read");
            outcome
                .targets
                .push((now - epoch, gcc.0.lock().unwrap().target_bitrate()));
        }

        if now >= next_report {
            path.drain_to(now);
            let arrivals = path.take_arrivals();
            for arrival in &arrivals {
                if let (Some(at), Some(sent)) =
                    (arrival.at, departures.remove(&arrival.twcc_sequence_number))
                {
                    outcome.max_queueing = outcome.max_queueing.max(path.queueing_delay(sent, at));
                }
            }
            if let Some(report) =
                twcc_feedback_on_clock(now + return_delay, epoch, MEDIA_SSRC, &arrivals)
            {
                feedback.push_back(report);
            }
            next_report += FEEDBACK_INTERVAL;
        }

        chain.handle_timeout(now).expect("timeout");
        while let Some(packet) = chain.poll_write() {
            let Packet::Rtp(ref rtp_packet) = packet.message.packet else {
                continue;
            };
            let bytes = rtp_packet.marshal_size();
            if packet.message.has(&Attribute::Padding) {
                outcome.padding_bytes += bytes;
                outcome.first_padding.get_or_insert(now - epoch);
            } else {
                outcome.media_bytes += bytes;
            }
            outcome.probe_packets += usize::from(is_probe(&packet));
            if let Some(sequence) = twcc_sequence_number_of(&packet) {
                departures.insert(sequence, packet.now);
                path.offer(packet.now, sequence, (bytes * 8) as f64);
            }
        }
        while chain.poll_read().is_some() {}
    }
    outcome
}

/// **An app-limited sender finds the path.** 250 kb/s on a clean 20 Mb/s, 80 ms path would sit
/// near 300 kb/s for ever: nothing it sends queues, so nothing says there is more. With padding to
/// probe with, the first probes show the path carries what they were sent at, and the target is at
/// the probing ceiling, 5 Mb/s, within two seconds — and stays there, held by the probes that
/// follow while the sender stays application-limited.
#[test]
fn an_app_limited_sender_reaches_the_probing_ceiling_and_stays() {
    let outcome = simulate(PathProfile::fast_link(), 30, true, true);

    let first_probe = outcome.first_padding.expect("a probe was sent");
    assert!(
        first_probe < Duration::from_millis(500),
        "the probes begin with the call, not at {first_probe:?}"
    );

    let reached = outcome
        .targets
        .iter()
        .find(|&&(_, target)| target >= 4_500_000.0)
        .map(|&(at, _)| at)
        .expect("the target never reached 90 % of the ceiling");
    assert!(
        reached <= first_probe + Duration::from_secs(2),
        "reached 4.5 Mb/s only after {reached:?}, first probe at {first_probe:?}"
    );

    for &(at, target) in outcome.targets.iter().filter(|&&(at, _)| at >= reached) {
        assert!(
            (4_500_000.0..=5_250_000.0).contains(&target),
            "the target left the ceiling at {at:?}: {target}"
        );
    }
    assert!(
        outcome.max_queueing < Duration::from_millis(50),
        "probing on a 20 Mb/s path queued {:?}",
        outcome.max_queueing
    );
    // The probes are a small share of what the sender sent.
    assert!(
        outcome.padding_bytes < outcome.media_bytes,
        "{} bytes of padding against {} of media",
        outcome.padding_bytes,
        outcome.media_bytes
    );
}

/// **Probing does not overrun a narrow path.** On 1 Mb/s the probes at 3 × and 6 × the start show
/// the path carries about 1 Mb/s, the target stays there, and no packet queues for 100 ms.
#[test]
fn probing_a_narrow_path_finds_it_without_filling_the_queue() {
    let profile = PathProfile {
        capacity_bits_per_second: 1_000_000.0,
        queue_capacity_bits: 1_000_000.0,
        ..PathProfile::fast_link()
    };
    let outcome = simulate(profile, 30, true, true);

    let highest = outcome.targets.iter().map(|&(_, t)| t).fold(0.0, f64::max);
    assert!(
        highest <= 1_100_000.0,
        "the target went to {highest} on a 1 Mb/s path"
    );
    assert!(
        outcome.max_queueing < Duration::from_millis(100),
        "a packet sat {:?} in the queue",
        outcome.max_queueing
    );
    let settled: Vec<f64> = outcome
        .targets
        .iter()
        .filter(|&&(at, _)| at >= Duration::from_secs(10))
        .map(|&(_, t)| t)
        .collect();
    assert!(
        settled.iter().all(|&t| t >= 250_000.0),
        "probing must not push the target under what is being sent: {settled:?}"
    );
}

/// **Without a padding source the sender is as it was.** The same estimator asks for probes and
/// the pacer, with nothing to fill them, sends none: not a byte but media, and a target held by
/// what the sender offers.
#[test]
fn without_padding_nothing_extra_is_sent_and_the_target_stays_capped() {
    let outcome = simulate(PathProfile::fast_link(), 20, false, true);

    assert_eq!(0, outcome.padding_bytes);
    assert_eq!(0, outcome.probe_packets);
    assert!(outcome.media_bytes > 0);
    let highest = outcome.targets.iter().map(|&(_, t)| t).fold(0.0, f64::max);
    assert!(
        highest < 500_000.0,
        "250 kb/s acknowledged must not carry the target past 500 kb/s, reached {highest}"
    );
    let settled = outcome
        .targets
        .iter()
        .filter(|&&(at, _)| at >= Duration::from_secs(5))
        .map(|&(_, t)| t)
        .fold(f64::INFINITY, f64::min);
    assert!(settled >= 250_000.0, "settled at {settled}");
}
