//! AIMD: what the target bitrate does in each state.

use super::overuse::Usage;
use super::state::RateControlState;
use std::time::{Duration, Instant};

/// Multiplier applied to the *acknowledged* rate when backing off.
pub const DEFAULT_DECREASE_FACTOR: f64 = 0.85;

/// Multiplicative growth per second while the link's capacity is unknown.
pub const DEFAULT_INCREASE_FACTOR: f64 = 1.08;

/// The round trip assumed until one is measured.
const DEFAULT_RTT: Duration = Duration::from_millis(200);

/// The target may be at most this multiple of the acknowledged rate, plus [`THROUGHPUT_SLACK`].
const THROUGHPUT_CAP_FACTOR: f64 = 1.5;

/// Extra headroom over the cap, so a sender whose encoder produces uneven output at a very low
/// rate is not pinned there by a momentarily low reading.
const THROUGHPUT_SLACK: f64 = 10_000.0;

/// The slowest the target climbs once the link's capacity is known, in bits per second per second.
const MIN_ADDITIVE_BITS_PER_SECOND: f64 = 4_000.0;

/// The smallest step a multiplicative climb takes, in bits per second.
const MIN_MULTIPLICATIVE_STEP: f64 = 1_000.0;

/// Frames per second assumed when sizing a packet from the target.
const FRAME_RATE: f64 = 30.0;

/// The largest media packet, in bits, used to work out how many packets a frame is spread over.
const PACKET_BITS: f64 = 1_200.0 * 8.0;

/// What the overuse detector adds to the round trip before the controller can react to a change.
const DETECTION_DELAY: Duration = Duration::from_millis(100);

/// How much each overuse reading counts towards the link capacity estimate.
const CAPACITY_WEIGHT: f64 = 0.05;

/// The AIMD controller: a usage signal and an acknowledged rate in, a target bitrate out.
///
/// # Additive versus multiplicative increase
///
/// Climbing multiplicatively is fast but overshoots, which on a path already known to be near its
/// limit means congesting it again immediately. So the controller keeps an estimate of the link's
/// capacity, taken from the rate acknowledged at each overuse. While it has one it climbs
/// additively, about one packet per response time, so the capacity is approached rather than
/// blown through. When the acknowledged rate leaves the range that estimate predicts, in either
/// direction, the estimate is dropped and the climb is multiplicative again: the path has
/// changed, and what was learnt about it no longer applies.
///
/// # Why the target is capped by what was acknowledged
///
/// The delay signal only says the queue is not growing. A sender that offers 250 kb/s on a fast
/// link sees a quiet queue however high its target is, and without a cap the target climbs on that
/// silence to a rate nothing has shown the path can carry. The target is therefore never raised
/// above 1.5 × the acknowledged rate plus 10 kb/s: it may grow to a bit beyond what is flowing,
/// not to anything.
///
/// Ported from libwebrtc's `AimdRateControl`.
#[derive(Debug, Clone)]
pub struct RateController {
    state: RateControlState,
    /// Current target, in bits per second.
    target: f64,
    min: f64,
    max: f64,
    decrease_factor: f64,
    increase_factor: f64,
    rtt: Duration,
    link_capacity: LinkCapacity,
    /// The last acknowledged rate seen, used when an update arrives without one.
    latest_throughput: f64,
    last_change: Option<Instant>,
}

impl RateController {
    /// A controller starting at `initial`, clamped to `min..=max`.
    ///
    /// **One clamp, from configuration** — see D3. Upstream clamps in two places with two different
    /// hard-coded ranges, and they disagree.
    pub fn new(initial: f64, min: f64, max: f64) -> Self {
        let initial = initial.clamp(min, max);
        Self {
            state: RateControlState::default(),
            target: initial,
            min,
            max,
            decrease_factor: DEFAULT_DECREASE_FACTOR,
            increase_factor: DEFAULT_INCREASE_FACTOR,
            rtt: DEFAULT_RTT,
            link_capacity: LinkCapacity::default(),
            latest_throughput: initial,
            last_change: None,
        }
    }

    /// How hard to back off, as a fraction of the acknowledged rate.
    pub fn with_decrease_factor(mut self, decrease_factor: f64) -> Self {
        self.decrease_factor = decrease_factor;
        self
    }

    /// The current target, in bits per second.
    pub fn target(&self) -> f64 {
        self.target
    }

    /// What the controller is doing.
    pub fn state(&self) -> RateControlState {
        self.state
    }

    /// The round trip time, which sets how fast the target climbs near capacity and how soon it
    /// may back off again.
    pub fn set_rtt(&mut self, rtt: Duration) {
        self.rtt = rtt;
    }

    /// Replace the target with an estimate made elsewhere, such as a probe's result.
    ///
    /// Counts as a change at `now`, so the next climb starts from there rather than from the last
    /// change before it.
    pub fn set_estimate(&mut self, bitrate: f64, now: Instant) {
        self.target = bitrate.clamp(self.min, self.max);
        self.last_change = Some(now);
    }

    /// Fold in a usage signal and the rate the far end has acknowledged.
    ///
    /// `throughput` is `None` when too little has been acknowledged to say. A backoff is computed
    /// from that rate, so on overuse the controller instead halves the target, and no more often
    /// than the round trip allows; otherwise it climbs against the last rate it knew.
    pub fn update(&mut self, now: Instant, usage: Usage, throughput: Option<f64>) -> f64 {
        if let Some(rate) = throughput {
            self.latest_throughput = rate;
        }

        if usage == Usage::Over {
            // Each backoff is given time to take effect before the next, unless the path is now
            // delivering less than half of what the target assumed.
            match throughput {
                Some(rate) if self.time_to_reduce_further(now, rate) => {}
                Some(_) => return self.target,
                None => {
                    // Overusing before anything has been acknowledged: there is no rate to back off
                    // from, and waiting for one would leave the queue growing. Halve the target
                    // instead, as often as each halving can be seen to take effect.
                    if self.interval_passed(now) {
                        self.set_estimate(self.target / 2.0, now);
                    }
                    return self.target;
                }
            }
        }

        let was_holding = self.state == RateControlState::Hold;
        self.state = self.state.next(usage);
        if was_holding && self.state == RateControlState::Increase {
            self.last_change = Some(now);
        }

        let throughput = self.latest_throughput;
        match self.state {
            RateControlState::Hold => {}

            RateControlState::Decrease => {
                // Back off from what the path is *delivering*, not from what we were aiming for.
                let mut decreased = throughput * self.decrease_factor;
                if decreased > self.target
                    && let Some(capacity) = self.link_capacity.estimate()
                {
                    decreased = capacity * self.decrease_factor;
                }
                // Never raise the rate on overuse.
                if decreased < self.target {
                    self.target = decreased.clamp(self.min, self.max);
                }

                if throughput < self.link_capacity.lower_bound() {
                    // Far below what was learnt about the link: that no longer describes it.
                    self.link_capacity.reset();
                }
                self.link_capacity.on_overuse_detected(throughput);

                // Hold until the queue has had time to clear.
                self.state = RateControlState::Hold;
                self.last_change = Some(now);
            }

            RateControlState::Increase => {
                if throughput > self.link_capacity.upper_bound() {
                    // Far above it: the link has grown, so climb to find out how far.
                    self.link_capacity.reset();
                }

                let limit = THROUGHPUT_CAP_FACTOR * throughput + THROUGHPUT_SLACK;
                // A target already above the cap, from a probe, is left where it is.
                if self.target < limit {
                    let step = if self.link_capacity.estimate().is_some() {
                        self.additive_increase(now)
                    } else {
                        self.multiplicative_increase(now)
                    };
                    self.target = (self.target + step).min(limit).clamp(self.min, self.max);
                }
                self.last_change = Some(now);
            }
        }

        self.target
    }

    /// Whether enough time has passed since the last change to back off again.
    fn time_to_reduce_further(&self, now: Instant, throughput: f64) -> bool {
        self.interval_passed(now) || throughput < 0.5 * self.target
    }

    /// Whether a round trip (between 10 and 200 ms) has passed since the last change.
    fn interval_passed(&self, now: Instant) -> bool {
        let interval = self
            .rtt
            .clamp(Duration::from_millis(10), Duration::from_millis(200));
        self.last_change
            .is_none_or(|last| now.saturating_duration_since(last) >= interval)
    }

    fn elapsed_since_change(&self, now: Instant) -> Option<f64> {
        self.last_change
            .map(|last| now.saturating_duration_since(last).as_secs_f64())
    }

    fn multiplicative_increase(&self, now: Instant) -> f64 {
        // Growth per second, scaled to the time since the last change and never for more than one
        // second at once.
        let seconds = self
            .elapsed_since_change(now)
            .map_or(1.0, |elapsed| elapsed.min(1.0));
        let alpha = self.increase_factor.powf(seconds);
        (self.target * (alpha - 1.0)).max(MIN_MULTIPLICATIVE_STEP)
    }

    fn additive_increase(&self, now: Instant) -> f64 {
        self.near_capacity_increase_rate() * self.elapsed_since_change(now).unwrap_or(0.0)
    }

    /// How fast to climb near capacity, in bits per second per second: one average packet per
    /// response time, and never less than 4 kb/s per second.
    ///
    /// The response time is the round trip plus about 100 ms for the detector to notice, doubled as
    /// libwebrtc does while its adaptive threshold is on: the threshold takes longer to see a queue
    /// build than a fixed one, so the climb is slower to match.
    fn near_capacity_increase_rate(&self) -> f64 {
        let frame_bits = self.target / FRAME_RATE;
        let packets_per_frame = (frame_bits / PACKET_BITS).ceil().max(1.0);
        let average_packet_bits = frame_bits / packets_per_frame;
        let response_time = 2.0 * (self.rtt + DETECTION_DELAY).as_secs_f64();
        (average_packet_bits / response_time).max(MIN_ADDITIVE_BITS_PER_SECOND)
    }
}

/// What the controller has learnt about the link's capacity: a moving average of the rate
/// acknowledged at each overuse, and how far those readings spread.
///
/// Works in kilobits per second, in which the spread is normalised and clamped.
#[derive(Debug, Clone)]
struct LinkCapacity {
    estimate_kbps: Option<f64>,
    /// The variance of the readings relative to the estimate.
    deviation: f64,
}

impl Default for LinkCapacity {
    fn default() -> Self {
        Self {
            estimate_kbps: None,
            deviation: 0.4,
        }
    }
}

impl LinkCapacity {
    /// The estimate, in bits per second.
    fn estimate(&self) -> Option<f64> {
        self.estimate_kbps.map(|kbps| kbps * 1000.0)
    }

    /// Three standard deviations above the estimate; unbounded while there is none.
    fn upper_bound(&self) -> f64 {
        self.estimate_kbps.map_or(f64::INFINITY, |kbps| {
            (kbps + 3.0 * self.standard_deviation(kbps)) * 1000.0
        })
    }

    /// Three standard deviations below the estimate; zero while there is none.
    fn lower_bound(&self) -> f64 {
        self.estimate_kbps.map_or(0.0, |kbps| {
            (kbps - 3.0 * self.standard_deviation(kbps)).max(0.0) * 1000.0
        })
    }

    fn reset(&mut self) {
        self.estimate_kbps = None;
    }

    /// The rate acknowledged when the queue was found growing is a reading of the capacity.
    fn on_overuse_detected(&mut self, throughput: f64) {
        let sample = throughput / 1000.0;
        let estimate = match self.estimate_kbps {
            Some(previous) => (1.0 - CAPACITY_WEIGHT) * previous + CAPACITY_WEIGHT * sample,
            None => sample,
        };
        self.estimate_kbps = Some(estimate);

        let error = estimate - sample;
        self.deviation = ((1.0 - CAPACITY_WEIGHT) * self.deviation
            + CAPACITY_WEIGHT * error * error / estimate.max(1.0))
        // 0.4 is about 14 kb/s at 500 kb/s and 2.5 about 35 kb/s: never certain, never lost.
        .clamp(0.4, 2.5);
    }

    fn standard_deviation(&self, estimate_kbps: f64) -> f64 {
        (self.deviation * estimate_kbps).sqrt()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: f64 = 100_000.0;
    const MAX: f64 = 10_000_000.0;
    /// How often feedback arrives in the tests.
    const STEP: Duration = Duration::from_millis(100);

    fn controller() -> RateController {
        RateController::new(1_000_000.0, MIN, MAX)
    }

    /// Overuse backs off to a fraction of what is being **acknowledged**, not of the target. On a
    /// path delivering far less than the sender is aiming for, those differ by the whole overshoot.
    #[test]
    fn overuse_backs_off_from_the_acknowledged_rate() {
        let epoch = Instant::now();
        let mut controller = RateController::new(2_000_000.0, MIN, MAX);

        let target = controller.update(epoch, Usage::Over, Some(600_000.0));

        assert!(
            (target - 510_000.0).abs() < 1.0,
            "expected 0.85 × 600 kb/s, got {target}"
        );
    }

    /// A quiet path climbs.
    #[test]
    fn a_quiet_path_increases() {
        let epoch = Instant::now();
        let mut controller = controller();

        let mut at = epoch;
        let before = controller.target();
        for _ in 0..20 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(1_000_000.0));
        }

        assert!(
            controller.target() > before,
            "a healthy path should be probed for more: {before} → {}",
            controller.target()
        );
    }

    /// With no estimate of the link, the climb is 8 % per second of the target.
    #[test]
    fn an_unknown_link_is_climbed_multiplicatively() {
        let epoch = Instant::now();
        let mut controller = controller();

        // The first quiet update only leaves hold; growth is measured from there.
        controller.update(epoch, Usage::Normal, Some(10_000_000.0));
        let before = controller.target();
        let mut at = epoch;
        for _ in 0..10 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(10_000_000.0));
        }

        let growth = controller.target() / before;
        assert!(
            (growth - 1.08).abs() < 0.005,
            "one second of a quiet path is 8 %, got {growth}"
        );
    }

    /// And climbs **carefully** once a backoff has taught it where the link tops out, rather than
    /// overshooting straight back into congestion.
    #[test]
    fn it_climbs_carefully_once_the_link_is_known() {
        let epoch = Instant::now();
        let mut controller = controller();

        controller.update(epoch, Usage::Over, Some(1_000_000.0));
        let after_backoff = controller.target();

        // Climb back towards it, with the acknowledged rate where the backoff found it.
        let mut at = epoch;
        let mut steps = 0;
        while controller.target() < after_backoff * 1.2 && steps < 1_000 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(1_000_000.0));
            steps += 1;
        }

        // About 16 kb/s per second at this rate: 170 kb/s takes ten seconds, not two.
        assert!(
            steps > 80,
            "approaching a known ceiling should take many steps, took {steps}"
        );
    }

    /// If the acknowledged rate climbs well past the link estimate, the link has grown: the
    /// estimate is dropped and the climb is multiplicative again.
    #[test]
    fn a_throughput_above_the_estimate_restores_multiplicative_growth() {
        let epoch = Instant::now();
        let mut controller = controller();
        controller.update(epoch, Usage::Over, Some(1_000_000.0));

        // Slow while the 1 Mb/s estimate stands.
        let mut at = epoch;
        for _ in 0..5 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(1_000_000.0));
        }
        let slow_start = controller.target();
        for _ in 0..10 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(1_000_000.0));
        }
        let slow = controller.target() / slow_start;

        // Then the path delivers twice that much.
        at += STEP;
        controller.update(at, Usage::Normal, Some(2_000_000.0));
        let fast_start = controller.target();
        for _ in 0..10 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(2_000_000.0));
        }
        let fast = controller.target() / fast_start;

        assert!(
            slow < 1.03,
            "near a known link a second adds under 3 %: {slow}"
        );
        assert!(
            (fast - 1.08).abs() < 0.005,
            "past the estimate it climbs by 8 % a second again: {fast}"
        );
    }

    /// The same, from below: an acknowledged rate far under the estimate when overuse is detected
    /// means the old estimate is stale, and the backoff starts a new one rather than leaning on it.
    #[test]
    fn a_throughput_far_below_the_estimate_replaces_it() {
        let epoch = Instant::now();
        let mut controller = controller();
        controller.update(epoch, Usage::Over, Some(1_000_000.0));

        // Overuse again, at a tenth of the rate, after the backoff has had time to settle.
        let at = epoch + Duration::from_millis(500);
        controller.update(at, Usage::Over, Some(100_000.0));

        assert_eq!(
            Some(100_000.0),
            controller.link_capacity.estimate(),
            "the stale estimate must be replaced, not averaged"
        );
    }

    /// An app-limited sender: the encoder produces 250 kb/s whatever the target says, the path is
    /// quiet, and nothing but the cap holds the target down. It may rise to 1.5 × what was
    /// acknowledged plus 10 kb/s, and no further however long it stays quiet.
    #[test]
    fn the_target_never_rises_above_the_cap() {
        let epoch = Instant::now();
        let mut controller = RateController::new(300_000.0, MIN, MAX);
        let cap = 1.5 * 250_000.0 + 10_000.0;

        let mut at = epoch;
        for _ in 0..600 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(250_000.0));
            assert!(
                controller.target() <= cap + 1.0,
                "the target {} passed the cap {cap}",
                controller.target()
            );
        }
        assert!(
            controller.target() > cap - 10_000.0,
            "it should climb up to the cap, not stay below it: {}",
            controller.target()
        );
    }

    /// Before anything has been acknowledged the cap is taken from the starting rate, so a first
    /// quiet minute cannot run away either.
    #[test]
    fn the_cap_comes_from_the_start_rate_until_something_is_acknowledged() {
        let epoch = Instant::now();
        let mut controller = RateController::new(300_000.0, MIN, MAX);

        let mut at = epoch;
        for _ in 0..600 {
            at += STEP;
            controller.update(at, Usage::Normal, None);
        }

        assert!(
            controller.target() <= 1.5 * 300_000.0 + 10_000.0 + 1.0,
            "got {}",
            controller.target()
        );
    }

    /// A target that was set above the cap, as a probe result will, is not dragged down by the cap
    /// and is not raised further.
    #[test]
    fn a_target_above_the_cap_is_left_alone() {
        let epoch = Instant::now();
        let mut controller = RateController::new(300_000.0, MIN, MAX);
        controller.set_estimate(2_000_000.0, epoch);

        let mut at = epoch;
        for _ in 0..50 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(250_000.0));
        }

        assert_eq!(2_000_000.0, controller.target());
    }

    /// A probe's result replaces the target, within the configured bounds.
    #[test]
    fn set_estimate_replaces_the_target_within_bounds() {
        let epoch = Instant::now();
        let mut controller = controller();

        controller.set_estimate(3_000_000.0, epoch);
        assert_eq!(3_000_000.0, controller.target());

        controller.set_estimate(50_000_000.0, epoch);
        assert_eq!(MAX, controller.target());
        controller.set_estimate(1.0, epoch);
        assert_eq!(MIN, controller.target());
    }

    /// Near capacity the climb is a packet per response time: slower with a longer round trip.
    #[test]
    fn the_additive_climb_slows_with_the_round_trip() {
        let epoch = Instant::now();
        let climb = |rtt_ms: u64| {
            let mut controller = controller();
            controller.set_rtt(Duration::from_millis(rtt_ms));
            controller.update(epoch, Usage::Over, Some(1_000_000.0));
            let start = controller.target();
            let mut at = epoch;
            for _ in 0..30 {
                at += STEP;
                controller.update(at, Usage::Normal, Some(1_000_000.0));
            }
            controller.target() - start
        };

        assert!(
            climb(50) > 2.0 * climb(400),
            "a longer round trip must climb more slowly"
        );
    }

    /// Without an acknowledged rate there is nothing to back off from, so overuse halves the target
    /// instead — once a round trip, so each halving has time to show.
    #[test]
    fn overuse_without_an_acknowledged_rate_halves_the_estimate_once_a_round_trip() {
        let epoch = Instant::now();
        let mut controller = controller();
        controller.set_estimate(4_000_000.0, epoch);

        // Too soon after the probe set the estimate: the round trip is 200 ms until measured.
        let at = epoch + Duration::from_millis(50);
        assert_eq!(4_000_000.0, controller.update(at, Usage::Over, None));

        let at = epoch + Duration::from_millis(200);
        assert_eq!(2_000_000.0, controller.update(at, Usage::Over, None));

        let at = at + Duration::from_millis(100);
        assert_eq!(2_000_000.0, controller.update(at, Usage::Over, None));

        controller.set_rtt(Duration::from_millis(20));
        let at = at + Duration::from_millis(20);
        assert_eq!(1_000_000.0, controller.update(at, Usage::Over, None));
    }

    /// One clamp, from configuration (D3). Upstream clamps twice with two different hard-coded
    /// ranges that disagree.
    #[test]
    fn the_target_stays_within_configured_bounds() {
        let epoch = Instant::now();
        let mut controller = RateController::new(MIN, MIN, 500_000.0);

        let mut at = epoch;
        for _ in 0..500 {
            at += STEP;
            controller.update(at, Usage::Normal, Some(10_000_000.0));
        }
        assert!(
            controller.target() <= 500_000.0,
            "ceiling breached: {}",
            controller.target()
        );

        for _ in 0..50 {
            at += Duration::from_millis(250);
            controller.update(at, Usage::Over, Some(1.0));
        }
        assert!(
            controller.target() >= MIN,
            "floor breached: {}",
            controller.target()
        );
    }

    /// A second backoff inside the round trip is not taken: the first has not had time to show up
    /// in the acknowledged rate. Unless the path is by now delivering under half of the target,
    /// when waiting only queues more.
    #[test]
    fn a_backoff_waits_for_the_last_one_to_take_effect() {
        let epoch = Instant::now();
        let mut controller = controller();

        controller.update(epoch, Usage::Over, Some(1_000_000.0));
        let after_first = controller.target();

        controller.update(
            epoch + Duration::from_millis(50),
            Usage::Over,
            Some(800_000.0),
        );
        assert_eq!(
            after_first,
            controller.target(),
            "too soon to back off again"
        );

        controller.update(
            epoch + Duration::from_millis(60),
            Usage::Over,
            Some(300_000.0),
        );
        assert!(
            controller.target() < after_first,
            "a collapse in delivery must not wait"
        );

        let before_third = controller.target();
        controller.update(
            epoch + Duration::from_millis(400),
            Usage::Over,
            Some(200_000.0),
        );
        assert!(
            controller.target() < before_third,
            "once the round trip has passed the next backoff is allowed"
        );
    }
}
