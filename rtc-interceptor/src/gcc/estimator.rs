//! `Gcc`: the delay half and the loss half, combined.

use super::acked::AckedBitrateEstimator;
use super::alr::AlrDetector;
use super::loss::LossController;
use super::overuse::{OveruseDetector, Usage};
use super::probe_controller::ProbeController;
use super::probe_estimator::ProbeBitrateEstimator;
use super::rate_control::RateController;
use super::slope::SlopeEstimator;
use crate::cc::estimator::{BandwidthEstimator, EstimatorStats};
use crate::probe::ProbeRequest;
use crate::rtpfb::acknowledgement::PacketReport;
use std::time::{Duration, Instant};

/// Rate to start from when nothing is known yet.
pub const DEFAULT_INITIAL_BITRATE: f64 = 300_000.0;
/// Floor. Below this a video call is not worth having.
pub const DEFAULT_MIN_BITRATE: f64 = 100_000.0;
/// Ceiling.
pub const DEFAULT_MAX_BITRATE: f64 = 100_000_000.0;

/// How much of the acknowledged rate a probe's result may not fall below.
const PROBE_THROUGHPUT_FRACTION: f64 = 0.85;

/// The round trip a set of reports shows: the least, over the packets acknowledged, of how long
/// ago each left less how long before the newest arrival it arrived.
///
/// The second term takes out the time the receiver held the report, which is not the path's.
fn round_trip(now: Instant, reports: &[PacketReport]) -> Option<Duration> {
    let arrivals = || {
        reports
            .iter()
            .filter(|report| report.arrived)
            .filter_map(|report| Some((report.departure, report.arrival?)))
    };
    let newest = arrivals().map(|(_, arrival)| arrival).max()?;
    arrivals()
        .map(|(departure, arrival)| {
            now.saturating_duration_since(departure)
                .saturating_sub(newest - arrival)
        })
        .min()
}

/// Google Congestion Control.
///
/// # The two halves
///
/// ```text
/// reports ─┬─▶ SlopeEstimator ─▶ OveruseDetector ─▶ RateController ─┬─▶ min ─▶ target
///          │                                            ▲   ▲       │
///          ├─▶ AckedBitrateEstimator ───────────────────┘   │       │
///          │   what is actually arriving                    │       │
///          ├─▶ ProbeBitrateEstimator ── a probe's result ───┘       │
///          └─▶ LossController ◀── the delay target ─────────────────┘
/// ```
///
/// The delay half never raises its target above 1.5 × the acknowledged rate plus 10 kb/s, so a
/// sender that offers little is not told it may send a great deal on the strength of a quiet queue.
/// The loss half never goes above the delay half.
///
/// # Probing
///
/// A sender that offers little never queues anything, so nothing it sees says the path could carry
/// more. Left to itself the estimate sits where the sender's own rate put it. So `Gcc` also decides
/// when to probe — see [`ProbeController`] — and reads the result: a cluster that arrives as it
/// left shows the path carries that rate, and the delay half takes it as the estimate at once
/// instead of climbing there. The loss half is moved with it, or it would hold the estimate at the
/// rate the last second's lowest target allows.
///
/// It sends none itself. The requests come out of [`poll_probe`](BandwidthEstimator::poll_probe)
/// and reach the pacer, which sends them if it has padding to send.
///
/// The two are combined by **`min`**: whichever signal is more pessimistic wins. A path can be
/// congested in either way independently — a deep buffer queues without losing, a shallow or lossy
/// one loses without queueing — so neither half alone is sufficient and taking the lower of the two
/// is the only combination that responds to both.
///
/// # Deliberate divergences from upstream
///
/// - **D3 — one clamp.** Applied once, here, from configuration. Upstream clamps inside the loss
///   controller to a hard-coded 100 kb/s–100 Mb/s *and* again in the rate controller to the
///   configured range, and the two disagree.
/// - **D4 — loss may move the target alone.** See [`LossController`].
/// - **No hidden headroom.** [`target_bitrate`](Self::target_bitrate) is what the pacer is asked
///   for. Upstream's pacer silently multiplies by 1.5, so its reported target and its wire rate
///   differ by half again.
/// - **No clock.** Every instant is a parameter, which is what makes a bitrate trajectory
///   reproducible.
pub struct Gcc {
    slope: SlopeEstimator,
    detector: OveruseDetector,
    acked: AckedBitrateEstimator,
    /// The round trip implied by the latest feedback.
    rtt: Option<Duration>,
    delay_control: RateController,
    loss_control: LossController,
    alr: AlrDetector,
    probe_estimator: ProbeBitrateEstimator,
    probe_controller: ProbeController,
    /// When the application-limited region the probe controller was last told of began.
    alr_reported: Option<Instant>,
    /// The usage the detector last reported, to see overuse end.
    last_usage: Usage,
    /// The latest instant any call carried, which a probe decided on outside a call is dated by.
    last_now: Option<Instant>,
    min: f64,
    max: f64,
    target: f64,
}

impl Default for Gcc {
    fn default() -> Self {
        Self::new(
            DEFAULT_INITIAL_BITRATE,
            DEFAULT_MIN_BITRATE,
            DEFAULT_MAX_BITRATE,
        )
    }
}

impl Gcc {
    /// An estimator starting at `initial`, held within `min..=max`.
    pub fn new(initial: f64, min: f64, max: f64) -> Self {
        let initial = initial.clamp(min, max);
        let mut alr = AlrDetector::new();
        alr.set_estimated_bitrate(initial);
        Self {
            slope: SlopeEstimator::new(),
            detector: OveruseDetector::new(),
            acked: AckedBitrateEstimator::new(),
            rtt: None,
            delay_control: RateController::new(initial, min, max),
            loss_control: LossController::new(initial, min, max),
            alr,
            probe_estimator: ProbeBitrateEstimator::new(),
            probe_controller: ProbeController::new(initial, max),
            alr_reported: None,
            last_usage: Usage::Normal,
            last_now: None,
            min,
            max,
            target: initial,
        }
    }

    /// The delay-based half's current target, in bits per second.
    pub fn delay_based_bitrate(&self) -> f64 {
        self.delay_control.target()
    }

    /// The loss-based half's current target, in bits per second.
    pub fn loss_based_bitrate(&self) -> f64 {
        self.loss_control.target()
    }

    /// Whether the sender is offering markedly less than the estimate, which is when probing is
    /// worth its cost.
    pub fn in_alr(&self) -> bool {
        self.alr.in_alr()
    }

    /// Probe every five seconds, at twice the estimate, for as long as the sender is
    /// application-limited. Off by default.
    ///
    /// Without it the estimate of a sender that stays small is only ever raised by the probes at
    /// the start and by what the application says it needs.
    pub fn set_alr_probing(&mut self, enable: bool) {
        self.probe_controller.enable_periodic_alr_probing(enable);
    }

    /// What the application will send if the path allows, in bits per second: the sum of what
    /// its encoders could produce.
    ///
    /// If it is more than the estimate while the sender is application-limited, probes follow at
    /// that rate and at twice it. It also sets how high any probe goes — twice this — in place of
    /// the default 5 Mb/s ceiling. `0` takes it back.
    pub fn set_max_allocated_bitrate(&mut self, bits_per_second: f64, now: Instant) {
        self.probe_controller
            .set_max_allocated_bitrate(bits_per_second, now);
    }

    /// Tell the probe controller where the application-limited region stands after bytes were
    /// sent.
    fn sync_alr(&mut self, now: Instant) {
        let start = self.alr.alr_start();
        if self.alr_reported.is_some() && start.is_none() {
            self.probe_controller.set_alr_ended(now);
        }
        self.probe_controller.set_alr_start(start);
        self.alr_reported = start;
    }
}

impl BandwidthEstimator for Gcc {
    fn on_reports(&mut self, now: Instant, reports: &[PacketReport]) {
        if reports.is_empty() {
            return;
        }
        self.last_now = Some(now);

        // Delay: group, filter, detect, control.
        let mut usage = self.detector.usage();
        for report in reports {
            if report.arrived {
                if let Some(arrival) = report.arrival {
                    self.acked.update(arrival, report.size);
                }
                self.probe_estimator.on_report(report);
            }
            if let Some(trend) = self.slope.accumulate(report) {
                usage = self.detector.update(trend.at, trend.estimate_ms);
            }
        }

        if let Some(rtt) = round_trip(now, reports) {
            self.rtt = Some(rtt);
            self.delay_control.set_rtt(rtt);
        }

        // A probe that shows what the path carries replaces the delay half's estimate outright,
        // unless the queue is growing, when the path is plainly carrying less than was sent. The
        // loss half is moved with it, or it would hold the estimate to what the last second's
        // lowest target allows.
        //
        // A probe that came in low is not allowed to pull the estimate below what the path is
        // plainly delivering: at least the lesser of the estimate it replaces and 85% of the
        // acknowledged rate.
        let probe = self.probe_estimator.take_estimate().map(|probe| {
            self.acked.bitrate().map_or(probe, |acked| {
                let floor = self
                    .delay_control
                    .target()
                    .min(acked * PROBE_THROUGHPUT_FRACTION);
                probe.max(floor)
            })
        });
        let delay_target = match probe {
            Some(probe) if usage != Usage::Over => {
                self.delay_control.set_estimate(probe, now);
                self.loss_control.set_send_bitrate(probe);
                self.delay_control.target()
            }
            _ => self.delay_control.update(now, usage, self.acked.bitrate()),
        };

        // Loss: a fraction over this batch, which may not go above the delay half.
        let lost = reports.iter().filter(|report| !report.arrived).count();
        let loss_target = self.loss_control.update(
            now,
            lost,
            reports.len(),
            delay_target,
            self.rtt.unwrap_or_default(),
        );

        // Whichever half is more pessimistic wins, clamped once (D3).
        self.target = delay_target.min(loss_target).clamp(self.min, self.max);

        self.alr.set_estimated_bitrate(self.target);
        self.probe_controller
            .set_estimated_bitrate(self.target, now);
        // The queue has drained since the estimate was cut: if the sender was not the cause,
        // what it fell from may be available again.
        if self.last_usage == Usage::Over && usage != Usage::Over {
            self.probe_controller.set_alr_start(self.alr.alr_start());
            self.probe_controller.request_probe(now);
        }
        self.last_usage = usage;
    }

    fn on_packet_sent(&mut self, now: Instant, size: usize, padding: bool) {
        self.last_now = Some(now);
        // The first packet out shows the transport is writable.
        self.probe_controller.on_network_available(now);
        if !padding {
            self.alr.on_bytes_sent(size, now);
            self.sync_alr(now);
        }
    }

    fn poll_probe(&mut self) -> Option<ProbeRequest> {
        self.probe_controller.poll_request()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.last_now = Some(now);
        self.probe_controller.handle_timeout(now);
    }

    /// Now, if a probe has been decided on and not taken; otherwise whatever the probe controller
    /// is waiting for.
    fn poll_timeout(&self) -> Option<Instant> {
        if self.probe_controller.has_request() {
            return self.last_now;
        }
        self.probe_controller.poll_timeout()
    }

    fn target_bitrate(&self) -> f64 {
        self.target
    }

    fn stats(&self) -> EstimatorStats {
        EstimatorStats {
            delay_based_bitrate: Some(self.delay_control.target()),
            loss_based_bitrate: Some(self.loss_control.target()),
            acknowledged_bitrate: self.acked.bitrate(),
            packet_loss: self.loss_control.loss(),
            round_trip_time: self.rtt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtcp::transport_feedbacks::cc_feedback_report::Ecn;
    use std::time::Duration;

    fn report(id: u64, departure: Instant, arrival_ms: Option<u64>) -> PacketReport {
        PacketReport {
            ssrc: 1,
            id,
            rtp_sequence_number: id as u16,
            is_twcc: true,
            twcc_sequence_number: id as u16,
            size: 1500,
            arrived: arrival_ms.is_some(),
            departure,
            arrival: arrival_ms.map(Duration::from_millis),
            ecn: Ecn::default(),
            probe: None,
        }
    }

    /// Empty feedback says nothing and must not move anything.
    #[test]
    fn empty_feedback_changes_nothing() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();
        let before = gcc.target_bitrate();

        gcc.on_reports(epoch, &[]);

        assert_eq!(before, gcc.target_bitrate());
    }

    /// The more pessimistic half wins. Here loss is catastrophic while delay is quiet, so the
    /// combined target must follow loss — which is the whole point of the `min`.
    #[test]
    fn the_more_pessimistic_half_wins() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();

        let mut at;
        for batch in 0..20u64 {
            at = epoch + Duration::from_millis(batch * 200);
            // Half the packets vanish; the ones that arrive do so promptly.
            let reports: Vec<PacketReport> = (0..10)
                .map(|index| {
                    let id = batch * 10 + index;
                    let departure = at + Duration::from_millis(index * 10);
                    let arrival = (index % 2 == 0).then(|| batch * 200 + index * 10 + 20);
                    report(id, departure, arrival)
                })
                .collect();
            gcc.on_reports(at, &reports);
        }

        assert!(
            gcc.target_bitrate() <= gcc.loss_based_bitrate() + 1.0,
            "the combined target must not exceed the loss half: {} vs {}",
            gcc.target_bitrate(),
            gcc.loss_based_bitrate()
        );
        assert!(
            gcc.target_bitrate() < DEFAULT_INITIAL_BITRATE,
            "50% loss must bring the target down, got {}",
            gcc.target_bitrate()
        );
    }

    /// One clamp, applied once at the combination point (D3).
    #[test]
    fn the_target_stays_within_configured_bounds() {
        let epoch = Instant::now();
        let mut gcc = Gcc::new(200_000.0, 150_000.0, 250_000.0);

        let mut at;
        for batch in 0..50u64 {
            at = epoch + Duration::from_millis(batch * 200);
            let reports: Vec<PacketReport> = (0..10)
                .map(|index| {
                    let id = batch * 10 + index;
                    let departure = at + Duration::from_millis(index * 10);
                    report(id, departure, Some(batch * 200 + index * 10 + 20))
                })
                .collect();
            gcc.on_reports(at, &reports);

            assert!(
                (150_000.0..=250_000.0).contains(&gcc.target_bitrate()),
                "target left its bounds: {}",
                gcc.target_bitrate()
            );
        }
    }

    /// The first packet out is the first evidence the transport is writable, so it is what starts
    /// the probing: 3 × and 6 × the starting rate, taken one at a time.
    #[test]
    fn the_first_packet_sent_asks_for_the_initial_probes() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();
        assert_eq!(None, gcc.poll_probe());
        assert_eq!(None, gcc.poll_timeout());

        gcc.on_packet_sent(epoch, 1_200, false);
        assert_eq!(
            Some(epoch),
            gcc.poll_timeout(),
            "a probe is waiting to be taken"
        );
        let first = gcc.poll_probe().expect("a first probe");
        let second = gcc.poll_probe().expect("a second probe");
        assert_eq!(None, gcc.poll_probe());
        assert_eq!(3.0 * DEFAULT_INITIAL_BITRATE, first.bits_per_second);
        assert_eq!(6.0 * DEFAULT_INITIAL_BITRATE, second.bits_per_second);

        gcc.on_packet_sent(epoch + Duration::from_millis(10), 1_200, false);
        assert_eq!(None, gcc.poll_probe(), "the start is probed once");
    }

    /// Ten packets of a cluster, sent 1 ms apart and received 1 ms apart: 8 Mb/s.
    fn cluster(epoch: Instant, id: u32, arrival_ms: u64) -> Vec<PacketReport> {
        (0..10u64)
            .map(|index| {
                let mut packet = report(
                    id as u64 * 10 + index,
                    epoch + Duration::from_millis(index),
                    Some(arrival_ms + index),
                );
                packet.size = 1_000;
                packet.probe = Some(crate::ProbeInfo {
                    cluster_id: id,
                    min_packets: 10,
                    min_bytes: 10_000,
                });
                packet
            })
            .collect()
    }

    /// **A probe that shows what the path carries is the estimate**, not a hint the climb may
    /// take or leave: the delay half and the loss half are both set to it.
    #[test]
    fn a_probe_result_becomes_the_target() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();

        gcc.on_reports(epoch + Duration::from_millis(100), &cluster(epoch, 1, 50));

        assert!(
            (gcc.target_bitrate() - 8_000_000.0).abs() < 1.0,
            "{}",
            gcc.target_bitrate()
        );
        assert!((gcc.delay_based_bitrate() - 8_000_000.0).abs() < 1.0);
        assert!((gcc.loss_based_bitrate() - 8_000_000.0).abs() < 1.0);
    }

    /// A steady 4 Mb/s over `milliseconds`, a packet of 1 000 bytes every 2 ms, each taking 30 ms.
    fn steady(epoch: Instant, from_ms: u64, milliseconds: u64) -> Vec<PacketReport> {
        (0..milliseconds / 2)
            .map(|index| {
                let sent = from_ms + index * 2;
                let mut packet = report(
                    1_000 + sent,
                    epoch + Duration::from_millis(sent),
                    Some(sent + 30),
                );
                packet.size = 1_000;
                packet
            })
            .collect()
    }

    /// A probe that came in far below what the path is plainly delivering is not taken at face
    /// value: it may not pull the estimate under 85 % of what is being acknowledged.
    #[test]
    fn a_low_probe_does_not_pull_the_estimate_below_the_acknowledged_rate() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();

        // A good probe sets the estimate high, and a second of 4 Mb/s is acknowledged.
        gcc.on_reports(epoch + Duration::from_millis(100), &cluster(epoch, 1, 50));
        for second in 0..2u64 {
            for batch in 0..10u64 {
                let from = second * 1_000 + batch * 100;
                gcc.on_reports(
                    epoch + Duration::from_millis(from + 130),
                    &steady(epoch, from, 100),
                );
            }
        }
        let acked = gcc
            .stats()
            .acknowledged_bitrate
            .expect("a rate is acknowledged");
        assert!(acked > 3_500_000.0, "{acked}");

        // Ten packets of 1 000 bytes, 8 ms apart: 1 Mb/s.
        let slow: Vec<PacketReport> = (0..10u64)
            .map(|index| {
                let mut packet = report(
                    5_000 + index,
                    epoch + Duration::from_millis(2_000 + index * 8),
                    Some(2_030 + index * 8),
                );
                packet.size = 1_000;
                packet.probe = Some(crate::ProbeInfo {
                    cluster_id: 2,
                    min_packets: 10,
                    min_bytes: 10_000,
                });
                packet
            })
            .collect();
        gcc.on_reports(epoch + Duration::from_millis(2_130), &slow);

        let floor = 0.85
            * gcc
                .stats()
                .acknowledged_bitrate
                .expect("still acknowledged");
        assert!(
            gcc.delay_based_bitrate() >= floor,
            "{} under {floor}",
            gcc.delay_based_bitrate()
        );
    }

    /// The round trip is not charged the time the receiver held the report: a queue that grew
    /// across the report adds to the newest packet's age, but not to the least.
    #[test]
    fn the_round_trip_is_not_inflated_by_the_feedback_interval() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();

        // Ten packets 10 ms apart whose delay grows from 20 ms by 5 ms each; the report leaves the
        // receiver as the last arrives, and takes 20 ms to come back.
        let reports: Vec<PacketReport> = (0..10u64)
            .map(|index| {
                report(
                    index,
                    epoch + Duration::from_millis(index * 10),
                    Some(index * 10 + 20 + index * 5),
                )
            })
            .collect();
        gcc.on_reports(epoch + Duration::from_millis(175), &reports);

        assert_eq!(
            Some(Duration::from_millis(40)),
            gcc.stats().round_trip_time,
            "20 ms there, 20 ms back"
        );
    }

    /// Packets that were not part of a cluster, or arrived late as a cluster, move nothing.
    #[test]
    fn a_cluster_that_did_not_arrive_changes_nothing() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();
        let before = gcc.target_bitrate();

        let lost: Vec<PacketReport> = cluster(epoch, 1, 50)
            .into_iter()
            .map(|mut packet| {
                packet.arrived = false;
                packet.arrival = None;
                packet
            })
            .collect();
        gcc.on_reports(epoch + Duration::from_millis(100), &lost);

        assert!(gcc.target_bitrate() <= before, "{}", gcc.target_bitrate());
    }

    /// The stats expose both halves, so an application can see *why* the target is where it is
    /// rather than only what it is.
    #[test]
    fn stats_report_both_halves() {
        let epoch = Instant::now();
        let mut gcc = Gcc::default();
        // Enough packets that a loss fraction can be worked out.
        let reports: Vec<PacketReport> = (0..20)
            .map(|id| report(id, epoch, (id % 2 == 0).then_some(20 + id)))
            .collect();
        gcc.on_reports(epoch + Duration::from_millis(100), &reports);

        let stats = gcc.stats();
        assert!(stats.delay_based_bitrate.is_some());
        assert!(stats.loss_based_bitrate.is_some());
        assert!(stats.packet_loss.is_some());
    }
}
