//! What a probe cluster says the path can carry.

use crate::probe::ProbeInfo;
use crate::rtpfb::acknowledgement::PacketReport;
use std::time::{Duration, Instant};

/// Share of a cluster's packets that must be acknowledged before it is read.
const MIN_RECEIVED_PACKETS_RATIO: f64 = 0.80;

/// Share of a cluster's bytes that must be acknowledged before it is read.
const MIN_RECEIVED_BYTES_RATIO: f64 = 0.80;

/// A cluster received more than this many times faster than it was sent is not believed: the
/// path cannot deliver faster than the sender sent, so the timestamps are wrong.
const MAX_VALID_RATIO: f64 = 2.0;

/// Below this share of the send rate, the cluster has saturated the link.
const MIN_RATIO_FOR_UNSATURATED_LINK: f64 = 0.9;

/// What a saturated link is credited with, as a share of what it delivered. The probe itself
/// queued, and a reading taken from a full queue is a little above what the link sustains.
const TARGET_UTILIZATION_FRACTION: f64 = 0.95;

/// How long a cluster is kept after its last packet arrived.
const MAX_CLUSTER_HISTORY: Duration = Duration::from_secs(1);

/// The longest a cluster may take to send or to arrive for its interval to mean anything.
const MAX_PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// Clusters held at once. Probes are requested a few at a time and a cluster is dropped after a
/// second, so this is far above what can be alive together; if it is ever exceeded the oldest is
/// forgotten.
const CAPACITY: usize = 8;

/// One cluster's acknowledged packets, folded into the ends and the totals.
#[derive(Debug, Clone, Copy)]
struct Cluster {
    id: u32,
    first_send: Instant,
    last_send: Instant,
    first_receive: Duration,
    last_receive: Duration,
    /// The size of the packet sent last: the rate over the send interval is what was sent *before*
    /// it, because that packet's bytes are not spread over the interval.
    size_last_send: usize,
    /// Likewise the packet received first, for the receive interval.
    size_first_receive: usize,
    size_total: usize,
    packets: u32,
}

/// Turns the acknowledged packets of probe clusters into a bitrate.
///
/// # How a cluster is read
///
/// The sender spaced the packets to be at one rate; the path spaced them out again as it could
/// carry them. If they arrive as spaced, the path carries at least that much and the cluster says
/// no more than the rate it was sent at. If they arrive stretched, the stretch is the link's rate.
///
/// Both rates are taken over the span between the first and last packet, leaving out the one that
/// opens the span on the receive side and the one that closes it on the send side: a span of `n`
/// packets has `n - 1` gaps, and the bytes of the packet at one end are not carried across any of
/// them.
///
/// - **Not read at all** until 80 % of the cluster's packets and bytes are acknowledged, since a
///   cluster with its tail missing measures the part that survived, which is biased.
/// - **Not believed** if it arrived more than twice as fast as it left, or over a span of zero or
///   more than a second, since those are timestamps, not paths.
/// - **Read as the lower of the two rates**, and as 95 % of the received rate when it was received
///   under 90 % of the send rate: the cluster saturated the link, and the queue it built holds
///   the reading a little above what the link sustains.
///
/// Ported from libwebrtc's `ProbeBitrateEstimator`.
#[derive(Debug, Clone)]
pub struct ProbeBitrateEstimator {
    clusters: [Option<Cluster>; CAPACITY],
    estimate: Option<f64>,
}

impl Default for ProbeBitrateEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbeBitrateEstimator {
    /// An estimator that has seen no cluster.
    pub fn new() -> Self {
        Self {
            clusters: [None; CAPACITY],
            estimate: None,
        }
    }

    /// Fold in an acknowledged packet of a probe cluster, returning the cluster's rate if this
    /// packet completed enough of it to read.
    ///
    /// Packets that did not arrive, and packets that were not part of a cluster, say nothing and
    /// are ignored.
    pub fn on_report(&mut self, report: &PacketReport) -> Option<f64> {
        let probe = report.probe?;
        let arrival = report.arrival.filter(|_| report.arrived)?;
        self.on_probe_packet(probe, report.size, report.departure, arrival)
    }

    /// The rate read from the cluster most recently completed, once.
    pub fn take_estimate(&mut self) -> Option<f64> {
        self.estimate.take()
    }

    fn on_probe_packet(
        &mut self,
        probe: ProbeInfo,
        size: usize,
        departure: Instant,
        arrival: Duration,
    ) -> Option<f64> {
        for slot in &mut self.clusters {
            if slot.is_some_and(|cluster| cluster.last_receive + MAX_CLUSTER_HISTORY < arrival) {
                *slot = None;
            }
        }

        let cluster = self.cluster_mut(probe.cluster_id, size, departure, arrival);
        if departure < cluster.first_send {
            cluster.first_send = departure;
        }
        if departure > cluster.last_send {
            cluster.last_send = departure;
            cluster.size_last_send = size;
        }
        if arrival < cluster.first_receive {
            cluster.first_receive = arrival;
            cluster.size_first_receive = size;
        }
        cluster.last_receive = cluster.last_receive.max(arrival);
        cluster.size_total += size;
        cluster.packets += 1;
        let cluster = *cluster;

        // Whole packets, so the share is truncated; bytes are rounded.
        let min_packets = (f64::from(probe.min_packets) * MIN_RECEIVED_PACKETS_RATIO) as u32;
        let min_bytes = (probe.min_bytes as f64 * MIN_RECEIVED_BYTES_RATIO).round() as usize;
        if cluster.packets < min_packets || cluster.size_total < min_bytes {
            return None;
        }

        let send_interval = cluster
            .last_send
            .saturating_duration_since(cluster.first_send);
        let receive_interval = cluster.last_receive.saturating_sub(cluster.first_receive);
        if send_interval.is_zero()
            || send_interval > MAX_PROBE_INTERVAL
            || receive_interval.is_zero()
            || receive_interval > MAX_PROBE_INTERVAL
        {
            return None;
        }

        let send_bytes = cluster.size_total.saturating_sub(cluster.size_last_send);
        let receive_bytes = cluster
            .size_total
            .saturating_sub(cluster.size_first_receive);
        let send_rate = send_bytes as f64 * 8.0 / send_interval.as_secs_f64();
        let receive_rate = receive_bytes as f64 * 8.0 / receive_interval.as_secs_f64();
        if send_rate <= 0.0 || receive_rate / send_rate > MAX_VALID_RATIO {
            return None;
        }

        let rate = if receive_rate < MIN_RATIO_FOR_UNSATURATED_LINK * send_rate {
            TARGET_UTILIZATION_FRACTION * receive_rate
        } else {
            send_rate.min(receive_rate)
        };
        self.estimate = Some(rate);
        Some(rate)
    }

    /// The cluster `id`, started from its first packet if it is new.
    fn cluster_mut(
        &mut self,
        id: u32,
        size: usize,
        departure: Instant,
        arrival: Duration,
    ) -> &mut Cluster {
        let index = self
            .clusters
            .iter()
            .position(|slot| slot.is_some_and(|cluster| cluster.id == id))
            .or_else(|| self.clusters.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                // Full: make room by forgetting the one that has gone longest without a packet.
                self.clusters
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, slot)| slot.map(|cluster| cluster.last_receive))
                    .map_or(0, |(index, _)| index)
            });
        let slot = &mut self.clusters[index];
        if !slot.is_some_and(|cluster| cluster.id == id) {
            *slot = Some(Cluster {
                id,
                first_send: departure,
                last_send: departure,
                first_receive: arrival,
                last_receive: arrival,
                size_last_send: size,
                size_first_receive: size,
                size_total: 0,
                packets: 0,
            });
        }
        slot.as_mut().expect("the slot was just filled")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLUSTER: u32 = 3;

    /// Rates are quotients of integers, so compare to a bit per second.
    fn assert_rate(expected: f64, actual: Option<f64>, message: &str) {
        let actual = actual.unwrap_or_else(|| panic!("no rate: {message}"));
        assert!(
            (actual - expected).abs() < 1.0,
            "{message}: {actual} vs {expected}"
        );
    }

    fn probe(min_packets: u32, min_bytes: usize) -> ProbeInfo {
        ProbeInfo {
            cluster_id: CLUSTER,
            min_packets,
            min_bytes,
        }
    }

    /// Feed `count` packets of `size` bytes, sent `send_us` apart and received `receive_us` apart,
    /// and return what the last of them read.
    fn run(
        estimator: &mut ProbeBitrateEstimator,
        epoch: Instant,
        count: u32,
        size: usize,
        send_us: u64,
        receive_us: u64,
        info: ProbeInfo,
    ) -> Option<f64> {
        let mut last = None;
        for index in 0..u64::from(count) {
            last = estimator.on_probe_packet(
                info,
                size,
                epoch + Duration::from_micros(index * send_us),
                Duration::from_millis(500) + Duration::from_micros(index * receive_us),
            );
        }
        last
    }

    /// A path that keeps up delivers what was sent: 9 gaps of 1 ms carry 9 000 bytes, 8 Mb/s.
    #[test]
    fn a_cluster_received_as_sent_reads_as_the_send_rate() {
        let mut estimator = ProbeBitrateEstimator::new();
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            1_000,
            1_000,
            probe(10, 10_000),
        );
        assert_rate(8_000_000.0, rate, "as sent");
        assert_rate(8_000_000.0, estimator.take_estimate(), "taken");
        assert_eq!(None, estimator.take_estimate(), "an estimate is read once");
    }

    /// Stretched to 2 ms apart, 9 000 bytes take 18 ms: 4 Mb/s, under 90 % of what was sent, so
    /// the link was saturated and the reading is 95 % of what it delivered.
    #[test]
    fn a_stretched_cluster_reads_as_95_percent_of_what_arrived() {
        let mut estimator = ProbeBitrateEstimator::new();
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            1_000,
            2_000,
            probe(10, 10_000),
        );
        assert_rate(0.95 * 4_000_000.0, rate, "95 % of 4 Mb/s");
    }

    /// 5 % short of the send rate is still a link that keeps up: the reading is the lower of the
    /// two, not the discounted one.
    #[test]
    fn a_nearly_unstretched_cluster_reads_as_the_lower_rate() {
        let mut estimator = ProbeBitrateEstimator::new();
        // Received 1 050 us apart: 9 000 B over 9.45 ms is 7.62 Mb/s, 95 % of the send rate.
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            1_000,
            1_050,
            probe(10, 10_000),
        )
        .expect("a rate");
        assert!((rate - 8_000_000.0 / 1.05).abs() < 1.0, "{rate}");
    }

    /// More than twice as fast received as sent cannot happen on a real path.
    #[test]
    fn a_cluster_received_over_twice_as_fast_as_it_was_sent_is_not_believed() {
        let mut estimator = ProbeBitrateEstimator::new();
        // 9 000 B over 3.6 ms received is 20 Mb/s against 8 sent: a ratio of 2.5.
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            1_000,
            400,
            probe(10, 10_000),
        );
        assert_eq!(None, rate);
        assert_eq!(None, estimator.take_estimate());
    }

    /// Just under twice is believed, at the lower of the two rates.
    #[test]
    fn a_ratio_just_under_two_is_still_valid() {
        let mut estimator = ProbeBitrateEstimator::new();
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            1_000,
            505,
            probe(10, 10_000),
        );
        assert_rate(8_000_000.0, rate, "the lower of 8 and 15.8 Mb/s");
    }

    /// 80 % of both the packets and the bytes, as whole numbers: of 10 packets of 1 000 bytes, 8.
    #[test]
    fn a_cluster_is_read_only_once_80_percent_of_it_is_acknowledged() {
        let mut estimator = ProbeBitrateEstimator::new();
        let epoch = Instant::now();
        let info = probe(10, 10_000);

        let seven = run(&mut estimator, epoch, 7, 1_000, 1_000, 1_000, info);
        assert_eq!(None, seven, "7 of 10 is not enough");

        let eight = estimator.on_probe_packet(
            info,
            1_000,
            epoch + Duration::from_micros(7_000),
            Duration::from_millis(500) + Duration::from_micros(7_000),
        );
        assert_rate(8_000_000.0, eight, "8 of 10 is, 7 000 B over 7 ms");
    }

    /// The bytes count as well as the packets: ten tiny packets are not a cluster of the size
    /// that was asked for.
    #[test]
    fn the_bytes_must_be_acknowledged_too() {
        let mut estimator = ProbeBitrateEstimator::new();
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            100,
            1_000,
            1_000,
            probe(10, 10_000),
        );
        assert_eq!(None, rate, "1 000 of 10 000 bytes is 10 %");
    }

    /// A cluster whose packets all share a send time has no send interval, so no rate.
    #[test]
    fn a_zero_interval_is_not_a_rate() {
        let mut estimator = ProbeBitrateEstimator::new();
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            0,
            1_000,
            probe(10, 10_000),
        );
        assert_eq!(None, rate);
    }

    /// An interval of more than a second is a stalled sender, not a probe.
    #[test]
    fn an_interval_over_a_second_is_not_a_rate() {
        let mut estimator = ProbeBitrateEstimator::new();
        let rate = run(
            &mut estimator,
            Instant::now(),
            10,
            1_000,
            200_000,
            1_000,
            probe(10, 10_000),
        );
        assert_eq!(None, rate, "9 gaps of 200 ms is 1.8 s to send");
    }

    /// Clusters read independently, so two in flight do not mix.
    #[test]
    fn clusters_are_read_apart() {
        let mut estimator = ProbeBitrateEstimator::new();
        let epoch = Instant::now();
        let first = ProbeInfo {
            cluster_id: 1,
            min_packets: 5,
            min_bytes: 5_000,
        };
        let second = ProbeInfo {
            cluster_id: 2,
            ..first
        };
        // Interleaved on the wire, as two clusters at different rates would be.
        let mut results = (None, None);
        for index in 0..6u64 {
            results.0 = estimator.on_probe_packet(
                first,
                1_000,
                epoch + Duration::from_micros(index * 1_000),
                Duration::from_millis(500) + Duration::from_micros(index * 1_000),
            );
            results.1 = estimator.on_probe_packet(
                second,
                1_000,
                epoch + Duration::from_micros(index * 500),
                Duration::from_millis(500) + Duration::from_micros(index * 500),
            );
        }
        assert_rate(8_000_000.0, results.0, "the slower cluster");
        assert_rate(16_000_000.0, results.1, "the faster cluster");
    }

    /// A cluster nothing has arrived for in a second is forgotten, so a late straggler starts a
    /// new one and cannot complete an old one.
    #[test]
    fn a_cluster_is_forgotten_after_a_second() {
        let mut estimator = ProbeBitrateEstimator::new();
        let epoch = Instant::now();
        let info = probe(10, 10_000);
        run(&mut estimator, epoch, 7, 1_000, 1_000, 1_000, info);

        // Two seconds later on the receiver's clock: the first seven are gone, so this is 1 of 10.
        let late = estimator.on_probe_packet(
            info,
            1_000,
            epoch + Duration::from_micros(7_000),
            Duration::from_millis(2_500),
        );
        assert_eq!(None, late);
    }

    /// With every slot taken, the one gone longest without a packet makes room.
    #[test]
    fn a_full_estimator_forgets_the_stalest_cluster() {
        let mut estimator = ProbeBitrateEstimator::new();
        let epoch = Instant::now();
        for id in 0..CAPACITY as u32 + 3 {
            estimator.on_probe_packet(
                ProbeInfo {
                    cluster_id: id,
                    min_packets: 5,
                    min_bytes: 5_000,
                },
                1_000,
                epoch,
                Duration::from_millis(500 + u64::from(id)),
            );
        }
        assert_eq!(CAPACITY, estimator.clusters.iter().flatten().count());
        assert!(
            estimator
                .clusters
                .iter()
                .flatten()
                .all(|cluster| cluster.id >= 3),
            "the three oldest were forgotten"
        );
    }

    /// Reports that are not probes, or did not arrive, are not read.
    #[test]
    fn only_arrived_probe_packets_count() {
        use rtcp::transport_feedbacks::cc_feedback_report::Ecn;
        let epoch = Instant::now();
        let report = |probe, arrived| PacketReport {
            ssrc: 1,
            id: 0,
            rtp_sequence_number: 0,
            is_twcc: true,
            twcc_sequence_number: 0,
            size: 1_000,
            arrived,
            departure: epoch,
            arrival: arrived.then_some(Duration::from_millis(500)),
            ecn: Ecn::default(),
            probe,
        };
        let mut estimator = ProbeBitrateEstimator::new();
        assert_eq!(None, estimator.on_report(&report(None, true)));
        assert_eq!(
            None,
            estimator.on_report(&report(Some(probe(1, 1)), false)),
            "a lost packet has no arrival"
        );
        assert!(estimator.clusters.iter().all(Option::is_none));
    }
}
