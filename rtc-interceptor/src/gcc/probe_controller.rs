//! When to probe, and how hard.

use crate::probe::ProbeRequest;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The first probe, as a multiple of the starting rate.
const FIRST_EXPONENTIAL_PROBE_SCALE: f64 = 3.0;

/// The second probe, as a multiple of the starting rate.
const SECOND_EXPONENTIAL_PROBE_SCALE: f64 = 6.0;

/// Each further probe, as a multiple of the estimate the last one produced.
const FURTHER_EXPONENTIAL_PROBE_SCALE: f64 = 2.0;

/// A probe result must exceed this share of the rate probed for the next probe to follow it.
const FURTHER_PROBE_THRESHOLD: f64 = 0.7;

/// How long to wait for a probe's result before giving up on it.
const MAX_WAITING_TIME_FOR_PROBING_RESULT: Duration = Duration::from_secs(1);

/// The ceiling when the application has said nothing about what it needs.
pub const DEFAULT_MAX_PROBING_BITRATE: f64 = 5_000_000.0;

/// How often to probe while application-limited, and how hard.
const ALR_PROBING_INTERVAL: Duration = Duration::from_secs(5);
const ALR_PROBE_SCALE: f64 = 2.0;

/// The application's declared need is probed for at this multiple of it, and at twice that.
const FIRST_ALLOCATION_PROBE_SCALE: f64 = 1.0;
const SECOND_ALLOCATION_PROBE_SCALE: f64 = 2.0;

/// Probes never go above this multiple of what the application has said it needs, which leaves
/// room for a bursty stream to overshoot without that overshoot being the first the path sees of
/// it.
const ALLOCATION_CEILING_SCALE: f64 = 2.0;

/// An estimate that falls to this share of the last or lower was a large drop.
const BITRATE_DROP_THRESHOLD: f64 = 0.66;

/// How soon after a large drop a recovery is probed for.
const BITRATE_DROP_TIMEOUT: Duration = Duration::from_secs(5);

/// What share of the rate before the drop a recovery probe is sent at.
const PROBE_FRACTION_AFTER_DROP: f64 = 0.85;

/// How long after leaving the application-limited region a drop is still probed for.
const ALR_ENDED_TIMEOUT: Duration = Duration::from_secs(3);

/// The least time between two probes for a drop.
const MIN_TIME_BETWEEN_DROP_PROBES: Duration = Duration::from_secs(5);

/// How far a probe may land under its rate and still be taken as having reached it.
const PROBE_UNCERTAINTY: f64 = 0.05;

/// Requests waiting to be taken. One decision makes at most two.
const PENDING_CAPACITY: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Nothing sent yet.
    Init,
    /// Probes are out and a result is awaited, and if it is good enough another follows.
    WaitingForProbingResult,
    /// No probe is expected.
    Complete,
}

/// Decides when the sender should probe, and at what rate.
///
/// # Why probe
///
/// An estimate that comes from queues can only climb as fast as a queue shows there is room, and
/// it starts low. A probe is a burst at a rate well above the estimate; if the far end receives
/// it at that rate the path is shown to carry it, and the estimate jumps there in one round trip
/// where it would have taken many to climb. And a sender that offers little never shows anything:
/// probing is how it finds out it may send more.
///
/// # When
///
/// - **At the start**, once the transport is writable, at 3 × and 6 × the starting rate. Whenever
///   a result exceeds 70 % of the rate probed, another follows at twice the result, until one
///   falls short or reaches the ceiling.
/// - **When the application raises what it needs** and the sender is application-limited, at that
///   rate and at twice it, because what it asks for is what it will be worse off without.
/// - **While application-limited**, if the application enables it, every five seconds at twice the
///   estimate: a sender that stays small never proves the path could carry more, and the path
///   may well have widened.
/// - **After a large drop** that has since recovered, at 85 % of the rate it fell from, if the
///   sender is or recently was application-limited: a drop it did not cause is likely to be gone
///   already, and the quickest way to find out is to ask.
///
/// # How high
///
/// Never above what the application has said it needs ×2 if it has said, and 5 Mb/s otherwise, and
/// never above the estimator's own ceiling. Beyond that the answer would not be used, and the
/// probe itself is traffic.
///
/// Ported from libwebrtc's `ProbeController`.
#[derive(Debug, Clone)]
pub struct ProbeController {
    state: State,
    network_available: bool,
    start_bitrate: f64,
    estimated_bitrate: f64,
    /// The estimator's own ceiling.
    max_bitrate: f64,
    /// What the application has said it needs, or 0 if it has not.
    max_allocated_bitrate: f64,
    /// A result above this triggers another probe; 0 when none is awaited.
    min_bitrate_to_probe_further: f64,
    last_probe_initiated: Option<Instant>,
    alr_start: Option<Instant>,
    alr_end: Option<Instant>,
    periodic_alr_probing: bool,
    last_large_drop: Option<Instant>,
    bitrate_before_last_large_drop: f64,
    last_drop_probe: Option<Instant>,
    next_cluster_id: u32,
    pending: VecDeque<ProbeRequest>,
}

impl ProbeController {
    /// A controller for a sender starting at `start_bitrate`, held to `max_bitrate`.
    pub fn new(start_bitrate: f64, max_bitrate: f64) -> Self {
        Self {
            state: State::Init,
            network_available: false,
            start_bitrate,
            estimated_bitrate: start_bitrate,
            max_bitrate,
            max_allocated_bitrate: 0.0,
            min_bitrate_to_probe_further: 0.0,
            last_probe_initiated: None,
            alr_start: None,
            alr_end: None,
            periodic_alr_probing: false,
            last_large_drop: None,
            bitrate_before_last_large_drop: 0.0,
            last_drop_probe: None,
            next_cluster_id: 1,
            pending: VecDeque::with_capacity(PENDING_CAPACITY),
        }
    }

    /// Probe while application-limited, every five seconds.
    pub fn enable_periodic_alr_probing(&mut self, enable: bool) {
        self.periodic_alr_probing = enable;
    }

    /// The next probe to send, if one has been decided on.
    pub fn poll_request(&mut self) -> Option<ProbeRequest> {
        self.pending.pop_front()
    }

    /// Whether a probe has been decided on and not yet taken.
    pub fn has_request(&self) -> bool {
        !self.pending.is_empty()
    }

    /// The transport can carry packets: start probing, if that has not begun.
    pub fn on_network_available(&mut self, now: Instant) {
        self.network_available = true;
        if self.state == State::Init && self.start_bitrate > 0.0 {
            // When probing at 1.8 Mb/s (6 × 300 kb/s) this sets a threshold of 1.26 Mb/s to
            // continue probing.
            self.initiate_probing(
                now,
                &[
                    FIRST_EXPONENTIAL_PROBE_SCALE * self.start_bitrate,
                    SECOND_EXPONENTIAL_PROBE_SCALE * self.start_bitrate,
                ],
                true,
            );
        }
    }

    /// Where the application-limited region began, or `None` if the sender is not in it.
    pub fn set_alr_start(&mut self, alr_start: Option<Instant>) {
        self.alr_start = alr_start;
    }

    /// The application-limited region ended at `now`.
    pub fn set_alr_ended(&mut self, now: Instant) {
        self.alr_end = Some(now);
    }

    /// What the application says it needs in total, in bits per second.
    ///
    /// If that is more than the estimate and the sender is application-limited, probe for it —
    /// at that rate and at twice it. Told in any other state, the figure is only remembered, as
    /// the ceiling for later probes.
    pub fn set_max_allocated_bitrate(&mut self, bits_per_second: f64, now: Instant) {
        let in_alr = self.alr_start.is_some();
        let changed = bits_per_second != self.max_allocated_bitrate;
        self.max_allocated_bitrate = bits_per_second;

        if self.state == State::Complete
            && changed
            && self.estimated_bitrate > 0.0
            && self.estimated_bitrate < self.max_bitrate
            && self.estimated_bitrate < bits_per_second
            && in_alr
        {
            self.initiate_probing(
                now,
                &[
                    bits_per_second * FIRST_ALLOCATION_PROBE_SCALE,
                    bits_per_second * SECOND_ALLOCATION_PROBE_SCALE,
                ],
                false,
            );
        }
    }

    /// The estimate is now `bits_per_second`.
    ///
    /// While a result is awaited, an estimate that shows the last probe nearly reached its rate
    /// is a reason to probe higher.
    pub fn set_estimated_bitrate(&mut self, bits_per_second: f64, now: Instant) {
        if self.state == State::WaitingForProbingResult
            && self.min_bitrate_to_probe_further > 0.0
            && bits_per_second > self.min_bitrate_to_probe_further
        {
            self.initiate_probing(
                now,
                &[FURTHER_EXPONENTIAL_PROBE_SCALE * bits_per_second],
                true,
            );
        }

        if bits_per_second < BITRATE_DROP_THRESHOLD * self.estimated_bitrate {
            self.last_large_drop = Some(now);
            self.bitrate_before_last_large_drop = self.estimated_bitrate;
        }
        self.estimated_bitrate = bits_per_second;
    }

    /// The delay-based estimate has recovered from overuse: probe for what it fell from.
    ///
    /// Only while application-limited or just after, since a sender that was sending all it could
    /// is as likely to have caused the overuse itself, and a probe would repeat it.
    pub fn request_probe(&mut self, now: Instant) {
        let in_alr = self.alr_start.is_some();
        let alr_ended_recently = self
            .alr_end
            .is_some_and(|end| now.saturating_duration_since(end) < ALR_ENDED_TIMEOUT);
        if !(in_alr || alr_ended_recently) || self.state != State::Complete {
            return;
        }

        let suggested = PROBE_FRACTION_AFTER_DROP * self.bitrate_before_last_large_drop;
        let min_expected = (1.0 - PROBE_UNCERTAINTY) * suggested;
        let recent_drop = self
            .last_large_drop
            .is_some_and(|drop| now.saturating_duration_since(drop) < BITRATE_DROP_TIMEOUT);
        let probed_recently = self.last_drop_probe.is_some_and(|probe| {
            now.saturating_duration_since(probe) <= MIN_TIME_BETWEEN_DROP_PROBES
        });
        if min_expected > self.estimated_bitrate && recent_drop && !probed_recently {
            self.last_drop_probe = Some(now);
            self.initiate_probing(now, &[suggested], false);
        }
    }

    /// Time has reached `now`: give up on a probe's result that is overdue, and probe if the
    /// sender has been application-limited long enough.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.last_probe_initiated.is_some_and(|initiated| {
            now.saturating_duration_since(initiated) > MAX_WAITING_TIME_FOR_PROBING_RESULT
        }) && self.state == State::WaitingForProbingResult
        {
            self.state = State::Complete;
            self.min_bitrate_to_probe_further = 0.0;
        }

        if self.periodic_alr_probing
            && self.state == State::Complete
            && self.estimated_bitrate > 0.0
            && let Some(alr_start) = self.alr_start
        {
            let next = self.next_alr_probe(alr_start);
            if now >= next {
                self.initiate_probing(now, &[self.estimated_bitrate * ALR_PROBE_SCALE], true);
            }
        }
    }

    /// When this controller next needs the time: a result's patience running out, or the next
    /// periodic probe falling due. `None` when it does not.
    ///
    /// Always after the last time handed to [`handle_timeout`](Self::handle_timeout) that acted
    /// on it, so a driver is not woken in a loop.
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::WaitingForProbingResult => self.last_probe_initiated.map(|initiated| {
                initiated + MAX_WAITING_TIME_FOR_PROBING_RESULT + Duration::from_millis(1)
            }),
            State::Complete if self.periodic_alr_probing && self.estimated_bitrate > 0.0 => {
                self.alr_start.map(|start| self.next_alr_probe(start))
            }
            _ => None,
        }
    }

    fn next_alr_probe(&self, alr_start: Instant) -> Instant {
        let since = self
            .last_probe_initiated
            .map_or(alr_start, |initiated| initiated.max(alr_start));
        since + ALR_PROBING_INTERVAL
    }

    /// The highest rate to probe at.
    fn ceiling(&self) -> f64 {
        if self.max_allocated_bitrate > 0.0 {
            (ALLOCATION_CEILING_SCALE * self.max_allocated_bitrate).min(self.max_bitrate)
        } else {
            DEFAULT_MAX_PROBING_BITRATE.min(self.max_bitrate)
        }
    }

    /// Queue a cluster at each rate, then set what happens to the result.
    fn initiate_probing(&mut self, now: Instant, rates: &[f64], mut probe_further: bool) {
        let ceiling = self.ceiling();
        let mut last = None;
        for &rate in rates {
            let rate = if rate > ceiling {
                // At the ceiling there is nowhere further to go.
                probe_further = false;
                ceiling
            } else {
                rate
            };
            // Two probes clamped to the same rate would measure the same thing twice.
            if last == Some(rate) || rate <= 0.0 {
                continue;
            }
            last = Some(rate);
            if self.pending.len() == PENDING_CAPACITY {
                self.pending.pop_front();
            }
            self.pending.push_back(ProbeRequest {
                cluster_id: self.next_cluster_id,
                bits_per_second: rate,
            });
            self.next_cluster_id = self.next_cluster_id.wrapping_add(1);
        }

        self.last_probe_initiated = Some(now);
        if probe_further {
            self.state = State::WaitingForProbingResult;
            self.min_bitrate_to_probe_further =
                last.map_or(0.0, |rate| rate * FURTHER_PROBE_THRESHOLD);
        } else {
            self.state = State::Complete;
            self.min_bitrate_to_probe_further = 0.0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: f64 = 300_000.0;
    const MAX: f64 = 100_000_000.0;

    fn rates(controller: &mut ProbeController) -> Vec<f64> {
        std::iter::from_fn(|| controller.poll_request())
            .map(|request| request.bits_per_second)
            .collect()
    }

    fn started(now: Instant) -> ProbeController {
        let mut controller = ProbeController::new(START, MAX);
        controller.on_network_available(now);
        rates(&mut controller);
        controller
    }

    /// Nothing is sent until the transport is up, and then 3 × and 6 × the start, with numbered
    /// clusters so their results can be told apart.
    #[test]
    fn the_first_probes_are_three_and_six_times_the_start_once_the_transport_is_writable() {
        let now = Instant::now();
        let mut controller = ProbeController::new(START, MAX);
        assert!(!controller.has_request());

        controller.on_network_available(now);
        let first = controller.poll_request().expect("a first probe");
        let second = controller.poll_request().expect("a second probe");
        assert_eq!(None, controller.poll_request());

        assert_eq!(900_000.0, first.bits_per_second);
        assert_eq!(1_800_000.0, second.bits_per_second);
        assert_ne!(first.cluster_id, second.cluster_id);
    }

    /// The start is not probed twice, however many times the transport reports it is up.
    #[test]
    fn the_start_is_probed_once() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.on_network_available(now + Duration::from_millis(5));
        assert!(!controller.has_request());
    }

    /// A result above 70 % of the last rate probed is a reason for another at twice the result;
    /// under it the probing ends.
    #[test]
    fn a_result_above_seventy_percent_of_the_last_probe_is_followed_by_one_at_twice_it() {
        let now = Instant::now();
        let mut controller = started(now);

        // 70 % of 1.8 Mb/s is 1.26 Mb/s.
        controller.set_estimated_bitrate(1_250_000.0, now + Duration::from_millis(200));
        assert!(!controller.has_request(), "under 70 % ends it");

        controller.set_estimated_bitrate(1_500_000.0, now + Duration::from_millis(300));
        assert_eq!(vec![3_000_000.0], rates(&mut controller));
    }

    /// Each follow-on probe is judged against the one before it.
    #[test]
    fn probing_goes_on_while_the_results_keep_up() {
        let now = Instant::now();
        let mut controller = started(now);

        controller.set_estimated_bitrate(1_800_000.0, now + Duration::from_millis(200));
        assert_eq!(vec![3_600_000.0], rates(&mut controller));
        // 70 % of 3.6 is 2.52.
        controller.set_estimated_bitrate(2_000_000.0, now + Duration::from_millis(300));
        assert!(!controller.has_request(), "a result under 70 % ends it");
    }

    /// The ceiling is 5 Mb/s without an allocation: a probe above it is cut to it, and it is the
    /// last.
    #[test]
    fn probing_stops_at_the_default_ceiling() {
        let now = Instant::now();
        let mut controller = started(now);

        controller.set_estimated_bitrate(3_600_000.0, now + Duration::from_millis(200));
        assert_eq!(
            vec![5_000_000.0],
            rates(&mut controller),
            "7.2 Mb/s is cut to 5"
        );
        controller.set_estimated_bitrate(5_000_000.0, now + Duration::from_millis(300));
        assert!(
            !controller.has_request(),
            "at the ceiling there is nothing to follow"
        );
    }

    /// An estimator capped under the default ceiling is never probed above its own cap.
    #[test]
    fn the_estimators_own_ceiling_wins_when_lower() {
        let now = Instant::now();
        let mut controller = ProbeController::new(START, 1_000_000.0);
        controller.on_network_available(now);
        assert_eq!(
            vec![900_000.0, 1_000_000.0],
            rates(&mut controller),
            "6 × is cut to the cap"
        );
    }

    /// Two probes cut to the same ceiling are one.
    #[test]
    fn probes_cut_to_the_same_ceiling_are_not_repeated() {
        let now = Instant::now();
        let mut controller = ProbeController::new(START, 800_000.0);
        controller.on_network_available(now);
        assert_eq!(vec![800_000.0], rates(&mut controller));
    }

    /// A result that never arrives is waited a second for, and not followed up afterwards.
    #[test]
    fn a_result_not_back_in_a_second_is_given_up_on() {
        let now = Instant::now();
        let mut controller = started(now);

        controller.handle_timeout(now + Duration::from_millis(1_000));
        controller.set_estimated_bitrate(2_000_000.0, now + Duration::from_millis(1_000));
        assert!(
            controller.has_request(),
            "at exactly a second it is still awaited"
        );
        rates(&mut controller);

        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_millis(1_001));
        controller.set_estimated_bitrate(2_000_000.0, now + Duration::from_millis(1_002));
        assert!(
            !controller.has_request(),
            "a result after that is not followed"
        );
    }

    /// The wake-up is after the patience has run out, so acting on it is progress.
    #[test]
    fn the_deadline_is_just_after_the_wait_and_moves_on_once_acted_on() {
        let now = Instant::now();
        let mut controller = started(now);

        let deadline = controller.poll_timeout().expect("a result is awaited");
        assert_eq!(now + Duration::from_millis(1_001), deadline);
        controller.handle_timeout(deadline);
        assert_eq!(None, controller.poll_timeout());
    }

    /// A drop to under two thirds of the estimate and a recovery in ALR is probed at 85 % of
    /// where it fell from, at most once in five seconds.
    #[test]
    fn a_large_drop_that_recovers_in_alr_is_probed_at_85_percent() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(2_000_000.0, now + Duration::from_secs(2));
        rates(&mut controller);
        controller.handle_timeout(now + Duration::from_secs(4));
        controller.set_alr_start(Some(now + Duration::from_secs(2)));

        let drop_at = now + Duration::from_secs(5);
        controller.set_estimated_bitrate(1_000_000.0, drop_at);
        controller.request_probe(drop_at + Duration::from_millis(500));
        assert_eq!(vec![1_700_000.0], rates(&mut controller));

        controller.set_estimated_bitrate(1_100_000.0, drop_at + Duration::from_secs(1));
        controller.request_probe(drop_at + Duration::from_secs(2));
        assert!(
            !controller.has_request(),
            "a second probe within five seconds"
        );
    }

    /// Not in ALR, and not just out of it: the sender was sending all it could and the drop is
    /// probably its own doing.
    #[test]
    fn a_drop_outside_alr_is_not_probed() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(2_000_000.0, now + Duration::from_secs(2));
        rates(&mut controller);
        controller.set_estimated_bitrate(1_000_000.0, now + Duration::from_secs(3));

        controller.request_probe(now + Duration::from_secs(3));
        assert!(!controller.has_request());

        controller.set_alr_ended(now + Duration::from_secs(2));
        controller.request_probe(now + Duration::from_secs(3));
        assert_eq!(
            vec![1_700_000.0],
            rates(&mut controller),
            "leaving ALR a second ago still counts"
        );
    }

    /// A drop that has already come back most of the way needs no probe.
    #[test]
    fn a_recovered_drop_is_not_probed() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(2_000_000.0, now + Duration::from_secs(2));
        rates(&mut controller);
        controller.set_alr_start(Some(now));
        controller.set_estimated_bitrate(1_000_000.0, now + Duration::from_secs(3));
        // 95 % of 1.7 Mb/s is 1.615: an estimate there already has what the probe would show.
        controller.set_estimated_bitrate(1_700_000.0, now + Duration::from_secs(4));

        controller.request_probe(now + Duration::from_secs(4));
        assert!(!controller.has_request());
    }

    /// While application-limited and enabled, a probe at twice the estimate every five seconds
    /// from the later of the region's start and the last probe.
    #[test]
    fn alr_probes_come_every_five_seconds_at_twice_the_estimate() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.enable_periodic_alr_probing(true);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(1_000_000.0, now + Duration::from_secs(2));
        controller.set_alr_start(Some(now + Duration::from_secs(2)));
        assert_eq!(
            Some(now + Duration::from_secs(7)),
            controller.poll_timeout(),
            "five seconds from the region's start"
        );

        controller.handle_timeout(now + Duration::from_millis(6_999));
        assert!(!controller.has_request());
        controller.handle_timeout(now + Duration::from_secs(7));
        assert_eq!(vec![2_000_000.0], rates(&mut controller));

        // And five seconds from that probe, not from the start of the region, once its result has
        // been waited for.
        controller.handle_timeout(now + Duration::from_secs(9));
        assert_eq!(
            Some(now + Duration::from_secs(12)),
            controller.poll_timeout()
        );
    }

    /// Off unless asked for, and only while limited.
    #[test]
    fn alr_probing_is_off_unless_enabled_and_only_in_alr() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_alr_start(Some(now));
        controller.handle_timeout(now + Duration::from_secs(10));
        assert!(!controller.has_request(), "not enabled");
        assert_eq!(None, controller.poll_timeout());

        controller.enable_periodic_alr_probing(true);
        controller.set_alr_start(None);
        controller.handle_timeout(now + Duration::from_secs(20));
        assert!(!controller.has_request(), "not in the region");
    }

    /// The application's need is probed at once and at twice, within twice itself.
    #[test]
    fn an_allocation_is_probed_at_its_rate_and_at_twice_it_in_alr() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(500_000.0, now + Duration::from_secs(2));
        controller.set_alr_start(Some(now));

        controller.set_max_allocated_bitrate(2_000_000.0, now + Duration::from_secs(3));
        assert_eq!(vec![2_000_000.0, 4_000_000.0], rates(&mut controller));
    }

    /// The probes of a large allocation stay inside twice it and inside the estimator's cap.
    #[test]
    fn an_allocation_raises_the_ceiling_to_twice_itself() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(500_000.0, now + Duration::from_secs(2));
        controller.set_alr_start(Some(now));

        controller.set_max_allocated_bitrate(8_000_000.0, now + Duration::from_secs(3));
        assert_eq!(
            vec![8_000_000.0, 16_000_000.0],
            rates(&mut controller),
            "past the 5 Mb/s default, which an allocation replaces"
        );
    }

    /// Not limited, already above it, or unchanged: no probe — the figure is only kept.
    #[test]
    fn an_allocation_is_not_probed_outside_alr_or_when_met_or_repeated() {
        let now = Instant::now();
        let mut controller = started(now);
        controller.handle_timeout(now + Duration::from_secs(2));
        controller.set_estimated_bitrate(500_000.0, now + Duration::from_secs(2));

        controller.set_max_allocated_bitrate(2_000_000.0, now + Duration::from_secs(3));
        assert!(!controller.has_request(), "not in ALR");

        controller.set_alr_start(Some(now));
        controller.set_max_allocated_bitrate(2_000_000.0, now + Duration::from_secs(3));
        assert!(!controller.has_request(), "unchanged");

        controller.set_max_allocated_bitrate(400_000.0, now + Duration::from_secs(3));
        assert!(!controller.has_request(), "the estimate already meets it");
    }
}
