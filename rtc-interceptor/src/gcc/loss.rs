//! The loss-based half: what to do when packets vanish without the queue growing.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// At or below this loss fraction the path is considered healthy and the rate may climb.
pub const DEFAULT_LOW_LOSS: f64 = 0.02;

/// Above this the path is considered congested and the rate must fall.
pub const DEFAULT_HIGH_LOSS: f64 = 0.10;

/// Fewer packets than this are not enough to say what fraction was lost; they are carried over
/// into the next report instead.
const MIN_PACKETS: usize = 20;

/// How far back the lowest target is looked up when climbing.
const INCREASE_WINDOW: Duration = Duration::from_secs(1);

/// The least time between two cuts, before the round trip is added.
const DECREASE_INTERVAL: Duration = Duration::from_millis(300);

/// Growth per [`INCREASE_WINDOW`].
const INCREASE_FACTOR: f64 = 1.08;

/// Added to every climb, so a very low target is not stuck: negligible at higher rates.
const INCREASE_SLACK: f64 = 1_000.0;

/// How many targets the history keeps. It holds one per loss report within a second, and a report
/// needs [`MIN_PACKETS`] packets, so this is far above what a call produces; if it is ever
/// exceeded the oldest is forgotten.
const HISTORY_CAPACITY: usize = 64;

/// Loss-based congestion control, as in libwebrtc's send-side bandwidth estimation.
///
/// # Why delay is not enough
///
/// A path can drop packets without ever queueing them — a wireless link with interference, or a
/// bottleneck whose buffer is so shallow that it overflows before the delay signal moves. The
/// delay-based half sees nothing there, so without this a sender keeps pushing into a link that is
/// discarding a tenth of what it sends.
///
/// Between the two thresholds nothing happens. That band is deliberate: a few per cent loss is
/// normal on a wireless link and reacting to it would give up capacity permanently.
///
/// # How it moves
///
/// - **Up** at 2 % loss or less: to 1.08 × the *lowest* target of the last second, plus 1 kb/s.
///   Starting from the minimum rather than the current target is what bounds the climb to 8 % a
///   second however often reports arrive, and lets it resume at once when loss clears.
/// - **Down** above 10 %: to `target × (1 − loss / 2)`, at most once per 300 ms plus a round trip,
///   so a cut is seen in the feedback before the next is made.
/// - **Never above the delay-based estimate**, which it is given on every call. Climbing past what
///   the delay half allows would only be undone by the combining `min`, and would leave the loss
///   half far above the rate it must restart from.
///
/// # Divergence from upstream (D4)
///
/// **This controller may move the target on its own.** Upstream's cannot: its `latestBitrate` is
/// only written inside `onDelayUpdate` (`send_side_bwe.go:304`), so on a lossy link *without*
/// queueing delay its loss estimate is computed and then never applied — exactly the case this
/// exists for. That is a bug rather than a design choice, and it is not inherited.
#[derive(Debug, Clone)]
pub struct LossController {
    /// Current loss-based target, in bits per second.
    target: f64,
    min: f64,
    max: f64,
    low: f64,
    high: f64,
    /// Packets lost and expected since the last loss fraction was worked out.
    lost: usize,
    expected: usize,
    /// The latest loss fraction.
    loss: Option<f64>,
    last_decrease: Option<Instant>,
    /// Recent targets, oldest first and strictly rising, so the front is the lowest within the
    /// window.
    history: VecDeque<(Instant, f64)>,
}

impl LossController {
    /// A controller starting at `initial`, clamped to `min..=max`.
    pub fn new(initial: f64, min: f64, max: f64) -> Self {
        Self {
            target: initial.clamp(min, max),
            min,
            max,
            low: DEFAULT_LOW_LOSS,
            high: DEFAULT_HIGH_LOSS,
            lost: 0,
            expected: 0,
            loss: None,
            last_decrease: None,
            history: VecDeque::with_capacity(HISTORY_CAPACITY),
        }
    }

    /// The current loss-based target, in bits per second.
    pub fn target(&self) -> f64 {
        self.target
    }

    /// Take `bitrate` as the target, because something measured it: a probe's result.
    ///
    /// The climb that follows starts from here rather than from the lowest target of the last
    /// second, which a probe has just made out of date.
    pub fn set_send_bitrate(&mut self, bitrate: f64) {
        self.target = bitrate.clamp(self.min, self.max);
        self.history.clear();
    }

    /// The loss fraction of the latest report, if enough packets have been reported to work one out.
    pub fn loss(&self) -> Option<f64> {
        self.loss
    }

    /// Fold in one batch of feedback: `lost` of `total` packets did not arrive.
    ///
    /// `delay_limit` is the delay-based half's target, which this one never exceeds, and `rtt` the
    /// round trip, which spaces out cuts.
    pub fn update(
        &mut self,
        now: Instant,
        lost: usize,
        total: usize,
        delay_limit: f64,
        rtt: Duration,
    ) -> f64 {
        self.target = self.target.min(delay_limit).clamp(self.min, self.max);
        if total == 0 {
            return self.target;
        }

        self.lost += lost;
        self.expected += total;
        if self.expected < MIN_PACKETS {
            return self.target;
        }
        let loss = (self.lost as f64 / self.expected as f64).min(1.0);
        self.lost = 0;
        self.expected = 0;
        self.loss = Some(loss);

        self.remember_target(now);

        if loss <= self.low {
            // Healthy: probe for more, from the lowest recent target.
            let lowest = self
                .history
                .front()
                .map_or(self.target, |&(_, target)| target);
            self.target = lowest * INCREASE_FACTOR + INCREASE_SLACK;
        } else if loss > self.high
            && self
                .last_decrease
                .is_none_or(|last| now.saturating_duration_since(last) >= DECREASE_INTERVAL + rtt)
        {
            // Losing badly: back off in proportion to how badly.
            self.target *= 1.0 - 0.5 * loss;
            self.last_decrease = Some(now);
        }
        // Between the thresholds: hold. A few per cent loss is normal, and reacting to it would
        // give up capacity permanently.

        self.target = self.target.min(delay_limit).clamp(self.min, self.max);
        self.target
    }

    /// Record the current target and drop what has aged out of the window.
    fn remember_target(&mut self, now: Instant) {
        // The window is closed at the old end by a millisecond, so a reading a full second old no
        // longer holds the climb back.
        while let Some(&(at, _)) = self.history.front() {
            if now.saturating_duration_since(at) + Duration::from_millis(1) <= INCREASE_WINDOW {
                break;
            }
            self.history.pop_front();
        }
        // A target that is not lower than this one can never be the lowest again.
        while self
            .history
            .back()
            .is_some_and(|&(_, target)| self.target <= target)
        {
            self.history.pop_back();
        }
        if self.history.len() == HISTORY_CAPACITY {
            self.history.pop_front();
        }
        self.history.push_back((now, self.target));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: f64 = 100_000.0;
    const MAX: f64 = 10_000_000.0;
    /// A delay-based estimate that never holds anything back.
    const NO_LIMIT: f64 = f64::INFINITY;
    const STEP: Duration = Duration::from_millis(100);
    const RTT: Duration = Duration::from_millis(100);

    fn controller() -> LossController {
        LossController::new(1_000_000.0, MIN, MAX)
    }

    /// One report of 100 packets, `lost` of them lost.
    fn report(controller: &mut LossController, at: Instant, lost: usize) -> f64 {
        controller.update(at, lost, 100, NO_LIMIT, RTT)
    }

    /// Heavy loss brings the target down — and does so on its own, with no delay signal anywhere.
    /// This is D4: upstream computes this and then never applies it.
    #[test]
    fn heavy_loss_lowers_the_target_on_its_own() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        let mut at = epoch;
        for _ in 0..10 {
            at += STEP;
            report(&mut controller, at, 20);
        }

        assert!(
            controller.target() < before,
            "20% loss must lower the target: {before} → {}",
            controller.target()
        );
    }

    /// Cuts are at most once per 300 ms plus the round trip: at 20 % loss and a 100 ms round trip,
    /// reports every 100 ms over one second bring three cuts, each by `1 − loss / 2`.
    #[test]
    fn cuts_are_spaced_by_the_round_trip() {
        let epoch = Instant::now();
        let mut controller = controller();

        let mut cuts = 0;
        let mut at = epoch;
        for _ in 0..10 {
            let before = controller.target();
            let after = report(&mut controller, at, 20);
            if after < before {
                cuts += 1;
                assert!(
                    (after / before - 0.9).abs() < 1e-9,
                    "20 % loss cuts to 90 %, got {}",
                    after / before
                );
            }
            at += STEP;
        }

        assert_eq!(3, cuts, "at t = 0, 400 and 800 ms");
    }

    /// A longer round trip spaces the cuts further apart.
    #[test]
    fn a_longer_round_trip_spaces_cuts_further() {
        let epoch = Instant::now();
        let count = |rtt: Duration| {
            let mut controller = controller();
            let mut cuts = 0;
            let mut at = epoch;
            for _ in 0..20 {
                let before = controller.target();
                if controller.update(at, 20, 100, NO_LIMIT, rtt) < before {
                    cuts += 1;
                }
                at += STEP;
            }
            cuts
        };

        assert!(count(Duration::from_millis(600)) < count(Duration::from_millis(50)));
    }

    /// A clean path climbs, but no faster than 8 % a second from the lowest target of the last
    /// second, however often reports arrive.
    #[test]
    fn a_clean_path_climbs_no_faster_than_eight_per_cent_a_second() {
        let epoch = Instant::now();
        let mut controller = controller();

        let mut trajectory = vec![controller.target()];
        let mut at = epoch;
        for _ in 0..100 {
            at += STEP;
            trajectory.push(report(&mut controller, at, 0));
        }

        assert!(
            controller.target() > 1.5 * trajectory[0],
            "a lossless path should be probed: {} → {}",
            trajectory[0],
            controller.target()
        );
        // The climb starts from the lowest target of the last second, which on a rising path is
        // the one a second back.
        for window in trajectory.windows(11) {
            let limit = window[0] * INCREASE_FACTOR + INCREASE_SLACK;
            assert!(
                window[10] <= limit + 1.0,
                "grew from {} to {} in a second, more than 8 % and 1 kb/s",
                window[0],
                window[10]
            );
        }
    }

    /// Updates arriving much faster than once a second do not compound the climb.
    #[test]
    fn frequent_reports_do_not_compound_the_climb() {
        let epoch = Instant::now();
        let mut controller = controller();

        let mut at = epoch;
        for _ in 0..100 {
            at += Duration::from_millis(10);
            report(&mut controller, at, 0);
        }

        // One second of reports: 8 % on the lowest target in it, once.
        assert!(
            controller.target() <= 1_000_000.0 * INCREASE_FACTOR + INCREASE_SLACK + 1.0,
            "a second of reports every 10 ms grew the target to {}",
            controller.target()
        );
    }

    /// The loss half never goes above what the delay half allows, and comes down with it.
    #[test]
    fn the_target_never_exceeds_the_delay_estimate() {
        let epoch = Instant::now();
        let mut controller = controller();

        let mut at = epoch;
        for _ in 0..100 {
            at += STEP;
            let target = controller.update(at, 0, 100, 1_200_000.0, RTT);
            assert!(target <= 1_200_000.0, "got {target}");
        }
        assert_eq!(
            1_200_000.0,
            controller.target(),
            "it should climb to the limit"
        );

        let target = controller.update(at + STEP, 0, 100, 700_000.0, RTT);
        assert!(
            target <= 700_000.0,
            "a falling delay estimate pulls it down: {target}"
        );
    }

    /// Fewer than twenty packets are not enough to say what fraction was lost, so they are carried
    /// into the next report rather than acted on.
    #[test]
    fn a_small_report_waits_for_more_packets() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        controller.update(epoch, 10, 10, NO_LIMIT, RTT);
        assert_eq!(before, controller.target(), "ten packets say nothing yet");
        assert_eq!(None, controller.loss());

        controller.update(epoch + STEP, 0, 10, NO_LIMIT, RTT);
        assert_eq!(Some(0.5), controller.loss(), "ten of twenty were lost");
        assert!(controller.target() < before, "and half lost is a cut");
    }

    /// The band between the thresholds is where nothing happens. A few per cent loss is normal on a
    /// wireless link, and reacting to it would give up capacity for good.
    #[test]
    fn moderate_loss_changes_nothing() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        let mut at = epoch;
        for _ in 0..20 {
            at += STEP;
            // 5%: above the 2% floor, below the 10% ceiling.
            report(&mut controller, at, 5);
        }

        assert_eq!(
            before,
            controller.target(),
            "loss inside the band must not move the target"
        );
    }

    /// Worse loss backs off harder — the reaction is proportional, not a fixed step.
    #[test]
    fn the_backoff_is_proportional_to_the_loss() {
        let epoch = Instant::now();
        let mut mild = controller();
        let mut severe = controller();

        let mut at = epoch;
        for _ in 0..5 {
            at += STEP;
            report(&mut mild, at, 12);
            report(&mut severe, at, 50);
        }

        assert!(
            severe.target() < mild.target(),
            "50% loss should back off further than 12%: {} vs {}",
            severe.target(),
            mild.target()
        );
    }

    /// Empty feedback says nothing, and must not be read as a perfect path.
    #[test]
    fn empty_feedback_changes_nothing() {
        let epoch = Instant::now();
        let mut controller = controller();
        let before = controller.target();

        assert_eq!(before, controller.update(epoch, 0, 0, NO_LIMIT, RTT));
        assert_eq!(None, controller.loss());
    }

    /// One clamp, from configuration (D3). Upstream clamps this controller to a hard-coded
    /// 100 kb/s–100 Mb/s that ignores the configured range entirely.
    #[test]
    fn the_target_stays_within_configured_bounds() {
        let epoch = Instant::now();
        let mut controller = LossController::new(MIN, MIN, 400_000.0);

        let mut at = epoch;
        for _ in 0..500 {
            at += STEP;
            report(&mut controller, at, 0);
        }
        assert!(
            controller.target() <= 400_000.0,
            "ceiling breached: {}",
            controller.target()
        );

        for _ in 0..500 {
            at += STEP;
            report(&mut controller, at, 90);
        }
        assert!(
            controller.target() >= MIN,
            "floor breached: {}",
            controller.target()
        );
    }
}
