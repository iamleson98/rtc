//! Whether the application is sending less than the path would carry.

use std::time::Instant;

/// How much of the target the sender must be using, at most, for the budget to count as unspent.
///
/// Deliberately conservative: a sender using two thirds of the estimate is already close enough to
/// it that nothing is gained by calling it limited.
pub const BANDWIDTH_USAGE_RATIO: f64 = 0.65;

/// The fraction of the budget that must be unspent for the region to begin.
pub const START_BUDGET_LEVEL: f64 = 0.80;

/// The fraction of the budget that must remain for the region to end.
pub const STOP_BUDGET_LEVEL: f64 = 0.50;

/// The span the budget covers, in seconds.
const WINDOW_SECONDS: f64 = 0.5;

/// Detects the application-limited region (ALR): a stretch in which the sender offers markedly
/// less than the estimate says the path carries.
///
/// # Why it matters
///
/// A delay-based estimator learns from queues. A sender that offers little never builds one, so
/// nothing it observes says the path could carry more, and its estimate can only drift. In ALR the
/// estimate is therefore not evidence of capacity but of how much the sender has tried — which is
/// when a probe is worth its cost, and when a probe's result is worth believing over the estimate.
///
/// # How
///
/// A budget that fills at 0.65 × the target and empties by the bytes sent, kept within half a
/// second either way. A sender at the target spends more than it earns and the budget empties; a
/// sender at half of it leaves the budget full. The region begins when more than 80 % of the budget
/// is unspent and ends when less than 50 % is, so the edge has a margin and a sender hovering at
/// the boundary does not flicker in and out.
///
/// Ported from libwebrtc's `AlrDetector` and `IntervalBudget`.
#[derive(Debug, Clone)]
pub struct AlrDetector {
    /// Budget fill rate, in bytes per second.
    fill_rate: f64,
    /// Bytes available; negative when the sender has overspent.
    remaining: f64,
    last_send: Option<Instant>,
    started: Option<Instant>,
}

impl Default for AlrDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl AlrDetector {
    /// A detector that has seen nothing and has no target yet, so cannot be in ALR.
    pub fn new() -> Self {
        Self {
            fill_rate: 0.0,
            remaining: 0.0,
            last_send: None,
            started: None,
        }
    }

    /// The estimate the sender is measured against, in bits per second.
    pub fn set_estimated_bitrate(&mut self, bits_per_second: f64) {
        self.fill_rate = bits_per_second.max(0.0) * BANDWIDTH_USAGE_RATIO / 8.0;
        let limit = self.limit();
        self.remaining = self.remaining.clamp(-limit, limit);
    }

    /// Count `bytes` of media sent at `now`.
    ///
    /// The first call only starts the clock: the time the bytes took to send is not known, so
    /// nothing can be said about the rate until a second one.
    pub fn on_bytes_sent(&mut self, bytes: usize, now: Instant) {
        let Some(last) = self.last_send.replace(now) else {
            return;
        };
        let elapsed = now.saturating_duration_since(last).as_secs_f64();
        let limit = self.limit();

        self.remaining = (self.remaining - bytes as f64).max(-limit);
        // Unspent budget carries over, up to the window: a sender that was quiet earns the right to
        // a burst, and that is what lets it be told apart from one that is merely paced.
        self.remaining = (self.remaining + self.fill_rate * elapsed).min(limit);

        let ratio = self.ratio();
        if ratio > START_BUDGET_LEVEL && self.started.is_none() {
            self.started = Some(now);
        } else if ratio < STOP_BUDGET_LEVEL {
            self.started = None;
        }
    }

    /// When the current region began, or `None` if the sender is not application-limited.
    pub fn alr_start(&self) -> Option<Instant> {
        self.started
    }

    /// Whether the sender is application-limited now.
    pub fn in_alr(&self) -> bool {
        self.started.is_some()
    }

    /// The most the budget holds either way, in bytes.
    fn limit(&self) -> f64 {
        self.fill_rate * WINDOW_SECONDS
    }

    /// The unspent share of the budget, from -1 (overspent by a window) to 1 (untouched).
    fn ratio(&self) -> f64 {
        let limit = self.limit();
        if limit == 0.0 {
            0.0
        } else {
            self.remaining / limit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 1 Mb/s, so the budget fills at 650 kb/s: 81 250 bytes a second, 40 625 to a full window.
    const TARGET: f64 = 1_000_000.0;

    fn detector() -> (AlrDetector, Instant) {
        let epoch = Instant::now();
        let mut detector = AlrDetector::new();
        detector.set_estimated_bitrate(TARGET);
        detector.on_bytes_sent(0, epoch);
        (detector, epoch)
    }

    /// Without a target there is no budget, so there is no ratio to be in the region by.
    #[test]
    fn nothing_is_limited_before_there_is_a_target() {
        let epoch = Instant::now();
        let mut detector = AlrDetector::new();
        detector.on_bytes_sent(0, epoch);
        detector.on_bytes_sent(0, epoch + Duration::from_secs(10));
        assert!(!detector.in_alr());
    }

    /// The region begins only above 80 % of the window, which an empty send reaches after 400 ms.
    #[test]
    fn the_region_begins_above_eighty_percent_of_the_budget() {
        let (mut detector, epoch) = detector();

        detector.on_bytes_sent(0, epoch + Duration::from_millis(399));
        assert!(!detector.in_alr(), "79.8 % is not above 80 %");

        detector.on_bytes_sent(0, epoch + Duration::from_millis(410));
        assert!(detector.in_alr(), "82 % is");
        assert_eq!(
            Some(epoch + Duration::from_millis(410)),
            detector.alr_start(),
            "and it began at the send that showed it"
        );
    }

    /// A sender at the target spends 1.54 times what the budget earns: the region ends once the
    /// budget has dropped under half, and not before.
    #[test]
    fn the_region_ends_below_fifty_percent_of_the_budget() {
        let (mut detector, epoch) = detector();
        detector.on_bytes_sent(0, epoch + Duration::from_millis(500));
        assert!(detector.in_alr());

        // 1 Mb/s is 125 bytes a millisecond and the budget earns 81.25 of them, so it falls
        // 43.75 bytes a millisecond from a full 40 625.
        let mut at = epoch + Duration::from_millis(500);
        let mut ended = None;
        for step in 1..=1_000u64 {
            at += Duration::from_millis(1);
            detector.on_bytes_sent(125, at);
            if !detector.in_alr() {
                ended = Some(step);
                break;
            }
        }
        // Half of the window is 20 312.5 bytes, which it passes after 464 milliseconds.
        let ended = ended.expect("a sender at the target must leave the region");
        assert!((463..=466).contains(&ended), "left after {ended} ms");
        assert_eq!(None, detector.alr_start());
    }

    /// Between the two levels nothing changes, which is what stops a sender on the boundary
    /// flickering.
    #[test]
    fn between_the_levels_the_region_holds() {
        let (mut detector, epoch) = detector();
        let mut at = epoch;
        // Fill, then drain to about 65 % — between 50 % and 80 % — and stay there.
        at += Duration::from_millis(500);
        detector.on_bytes_sent(0, at);
        assert!(detector.in_alr());
        at += Duration::from_millis(1);
        detector.on_bytes_sent(6_000, at);
        assert!(detector.in_alr(), "at about 85 % it is still in the region");
        at += Duration::from_millis(1);
        detector.on_bytes_sent(6_000, at);
        assert!(detector.in_alr(), "at about 70 % it is");
        let started = detector.alr_start();

        at += Duration::from_millis(1);
        detector.on_bytes_sent(6_000, at);
        assert_eq!(
            started,
            detector.alr_start(),
            "and it is the same region, not a new one"
        );
    }

    /// A sender at 40 % of the target never reaches the region's far edge: the budget stays full.
    #[test]
    fn a_quiet_sender_stays_in_the_region() {
        let (mut detector, epoch) = detector();
        let mut at = epoch;
        for _ in 0..300 {
            at += Duration::from_millis(10);
            // 400 kb/s is 500 bytes every 10 ms.
            detector.on_bytes_sent(500, at);
        }
        assert!(detector.in_alr());
    }

    /// The first send gives the detector no interval to measure, so it only starts the clock.
    #[test]
    fn the_first_send_only_starts_the_clock() {
        let epoch = Instant::now();
        let mut detector = AlrDetector::new();
        detector.set_estimated_bitrate(TARGET);
        detector.on_bytes_sent(1_000_000, epoch);
        detector.on_bytes_sent(0, epoch + Duration::from_millis(500));
        assert!(
            detector.in_alr(),
            "the first send's bytes were not counted against the budget"
        );
    }

    /// Lowering the target shrinks the budget, and what is held cannot exceed the new window.
    #[test]
    fn a_new_target_re_clamps_the_budget() {
        let (mut detector, epoch) = detector();
        detector.on_bytes_sent(0, epoch + Duration::from_millis(500));
        detector.set_estimated_bitrate(TARGET / 10.0);
        // 0.5 s at 65 kb/s is a 4 062-byte window and the budget is full again, so one more
        // packet of 3 000 bytes leaves about 26 % of it.
        detector.on_bytes_sent(3_000, epoch + Duration::from_millis(501));
        assert!(
            !detector.in_alr(),
            "a full window of the old target is not kept"
        );
    }
}
