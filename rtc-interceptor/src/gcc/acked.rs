//! The throughput the far end has acknowledged, as a Bayesian estimate over short windows.

use std::time::Duration;

/// The first window, long enough to give a stable sample to start the estimate from.
const INITIAL_WINDOW_MS: i64 = 500;

/// Every window after the first.
const WINDOW_MS: i64 = 150;

/// How much a sample's distance from the estimate counts against it. Larger distrusts outliers
/// more, so a single odd window moves the estimate less.
const UNCERTAINTY_SCALE: f64 = 10.0;

/// How much uncertainty the estimate gains per update, modelling that the real rate drifts.
const PROCESS_VARIANCE: f64 = 5.0;

/// The variance the estimate starts with.
const INITIAL_VARIANCE: f64 = 50.0;

/// The throughput the receiver has acknowledged, in bits per second.
///
/// # Why a Bayesian estimate and not a plain window
///
/// This is the number AIMD caps itself with (at most 1.5 × this) and backs off to (0.85 × this), so
/// it has to be right in both directions. A plain sliding window reads a sender that sends in
/// bursts as swinging between nothing and double, and a bandwidth estimate that follows it
/// oscillates with it. Here each fixed window yields a sample, and the estimate moves towards the
/// sample by a weight that falls as the sample sits further from it: a window that differs wildly
/// from the established rate is probably an artefact of how packets fell into the windows, and
/// counts for little, while a steady drift is followed.
///
/// Ported from libwebrtc's `BitrateEstimator`, without its alr and small-sample variants, which
/// are off by default there.
///
/// # Time
///
/// Driven by the receiver's arrival times, not by when feedback reached this endpoint. Feedback
/// arrives in batches; counting a batch at the instant it was read would pile a hundred
/// milliseconds of packets onto one point and the windows would measure the feedback cadence.
#[derive(Debug, Clone)]
pub struct AckedBitrateEstimator {
    /// Bytes acknowledged in the window being filled.
    sum_bytes: usize,
    /// How much of the window being filled has elapsed.
    current_window_ms: i64,
    /// Arrival time of the last packet counted, in milliseconds on the receiver's clock.
    prev_time_ms: Option<i64>,
    /// The estimate, in kilobits per second; `None` until the first window completes.
    estimate_kbps: Option<f64>,
    variance: f64,
}

impl Default for AckedBitrateEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl AckedBitrateEstimator {
    /// An estimator that has seen nothing.
    pub fn new() -> Self {
        Self {
            sum_bytes: 0,
            current_window_ms: 0,
            prev_time_ms: None,
            estimate_kbps: None,
            variance: INITIAL_VARIANCE,
        }
    }

    /// Count `bytes` that arrived at `arrival`, a time on the receiver's clock.
    ///
    /// Arrivals are expected in order. One that is earlier than the last is counted as arriving at
    /// the same instant rather than restarting the window, because reports come in send order and
    /// a reordered packet is not evidence that the clock jumped.
    pub fn update(&mut self, arrival: Duration, bytes: usize) {
        let at_ms = i64::try_from(arrival.as_millis()).unwrap_or(i64::MAX);
        let window_ms = if self.estimate_kbps.is_none() {
            INITIAL_WINDOW_MS
        } else {
            WINDOW_MS
        };

        let Some(sample_kbps) = self.fill_window(at_ms, bytes, window_ms) else {
            return;
        };
        let Some(estimate) = self.estimate_kbps else {
            // The first sample starts the estimate.
            self.estimate_kbps = Some(sample_kbps);
            return;
        };

        // How far the sample is from the estimate, relative to its size, is its uncertainty.
        let uncertainty = UNCERTAINTY_SCALE * (estimate - sample_kbps).abs() / estimate.max(1.0);
        let sample_variance = uncertainty * uncertainty;
        let predicted_variance = self.variance + PROCESS_VARIANCE;

        // A weighted mean: the less certain the sample, the more the estimate keeps its value.
        self.estimate_kbps = Some(
            (sample_variance * estimate + predicted_variance * sample_kbps)
                / (sample_variance + predicted_variance),
        );
        self.variance =
            sample_variance * predicted_variance / (sample_variance + predicted_variance);
    }

    /// The acknowledged throughput in bits per second, or `None` before the first window is full.
    pub fn bitrate(&self) -> Option<f64> {
        self.estimate_kbps.map(|kbps| kbps * 1000.0)
    }

    /// Add `bytes` at `at_ms` to the current window, returning the window's rate in kilobits per
    /// second if this arrival completed it.
    fn fill_window(&mut self, at_ms: i64, bytes: usize, window_ms: i64) -> Option<f64> {
        let at_ms = self.prev_time_ms.map_or(at_ms, |prev| at_ms.max(prev));
        if let Some(prev) = self.prev_time_ms {
            self.current_window_ms += at_ms - prev;
            // Nothing for a whole window: whatever was counted no longer describes the rate.
            if at_ms - prev > window_ms {
                self.sum_bytes = 0;
                self.current_window_ms %= window_ms;
            }
        }
        self.prev_time_ms = Some(at_ms);

        let mut sample = None;
        if self.current_window_ms >= window_ms {
            sample = Some(8.0 * self.sum_bytes as f64 / window_ms as f64);
            self.current_window_ms -= window_ms;
            self.sum_bytes = 0;
        }
        self.sum_bytes += bytes;
        sample
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `packets` of `size` bytes, one every `gap_ms`, starting at `start_ms`.
    fn feed(
        estimator: &mut AckedBitrateEstimator,
        start_ms: u64,
        gap_ms: u64,
        packets: u64,
        size: usize,
    ) {
        for index in 0..packets {
            estimator.update(Duration::from_millis(start_ms + index * gap_ms), size);
        }
    }

    /// Nothing is said until the first (500 ms) window has filled: a rate over less than that is
    /// too noisy to cap a sender with.
    #[test]
    fn it_says_nothing_before_the_first_window() {
        let mut estimator = AckedBitrateEstimator::new();

        feed(&mut estimator, 0, 10, 40, 1500);
        assert_eq!(
            None,
            estimator.bitrate(),
            "400 ms is inside the first window"
        );

        feed(&mut estimator, 400, 10, 20, 1500);
        assert!(estimator.bitrate().is_some(), "600 ms has filled it");
    }

    /// A steady stream reads its own rate back.
    #[test]
    fn it_measures_a_steady_stream() {
        let mut estimator = AckedBitrateEstimator::new();

        // 1500 bytes every 10 ms is 1.2 Mb/s.
        feed(&mut estimator, 0, 10, 300, 1500);

        let rate = estimator.bitrate().expect("three seconds is plenty");
        assert!(
            (rate - 1_200_000.0).abs() < 60_000.0,
            "expected about 1.2 Mb/s, got {rate}"
        );
    }

    /// The first window is 500 ms and the ones after it 150 ms: the second estimate must arrive
    /// 150 ms after the first, not 500.
    #[test]
    fn windows_after_the_first_are_short() {
        let mut estimator = AckedBitrateEstimator::new();
        feed(&mut estimator, 0, 10, 52, 1500);
        let first = estimator.bitrate().expect("first window");

        // Twice the rate for 160 ms: one short window's worth, no more.
        feed(&mut estimator, 520, 5, 32, 1500);
        let second = estimator.bitrate().expect("estimate");

        assert!(
            second > first,
            "a 150 ms window of double the rate must already move the estimate: {first} → {second}"
        );
    }

    /// A window that differs a lot from the established rate is distrusted, so one stray window
    /// moves the estimate only a little — but a lasting change is followed.
    #[test]
    fn an_outlier_window_counts_for_little_and_a_lasting_change_is_followed() {
        let mut estimator = AckedBitrateEstimator::new();
        feed(&mut estimator, 0, 10, 100, 1500);
        let steady = estimator.bitrate().expect("rate");

        // One window at half the rate, then back to normal.
        feed(&mut estimator, 1000, 20, 8, 1500);
        feed(&mut estimator, 1160, 10, 30, 1500);
        let after_outlier = estimator.bitrate().expect("rate");
        assert!(
            after_outlier > steady * 0.85,
            "one odd window must not drag the estimate down: {steady} → {after_outlier}"
        );

        // Then a rate a third as high, held for three seconds.
        feed(&mut estimator, 1500, 30, 100, 1500);
        let lowered = estimator.bitrate().expect("rate");
        assert!(
            lowered < steady * 0.6,
            "a lasting drop must be followed: {steady} → {lowered}"
        );
    }

    /// A silence longer than a window forgets what was counted, so the next window is not
    /// credited with bytes from before the gap.
    #[test]
    fn a_silence_forgets_the_bytes_before_it() {
        let mut estimator = AckedBitrateEstimator::new();
        feed(&mut estimator, 0, 10, 100, 1500);
        let steady = estimator.bitrate().expect("rate");

        feed(&mut estimator, 3_000, 100, 20, 1500);
        let sparse = estimator.bitrate().expect("rate");

        assert!(
            sparse < steady / 2.0,
            "a slow trickle after a pause must read slow: {steady} → {sparse}"
        );
    }

    /// An arrival earlier than the last is folded into it rather than restarting the window.
    #[test]
    fn a_reordered_arrival_does_not_restart_the_window() {
        let mut estimator = AckedBitrateEstimator::new();
        feed(&mut estimator, 0, 10, 40, 1500);

        estimator.update(Duration::from_millis(300), 1500);
        feed(&mut estimator, 400, 10, 20, 1500);

        let rate = estimator.bitrate().expect("window filled");
        assert!(
            rate > 1_000_000.0,
            "the bytes before the reordered packet must still count: {rate}"
        );
    }
}
