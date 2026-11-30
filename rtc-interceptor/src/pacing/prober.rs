//! Schedules probe clusters: when each packet of a burst at a given rate is due.

use crate::probe::{PROBE_MIN_DURATION, PROBE_MIN_PACKETS, ProbeInfo, ProbeRequest};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The smallest probe packet, in bytes. What is sent is scaled with the rate being probed, and
/// this is what it settles at for a low one: below it the per-packet overhead is most of the probe.
const MIN_PROBE_PACKET_BYTES: usize = 200;

/// The spacing the schedule is built to allow at the least: a probe packet is sized to take at
/// least twice this at its rate, so that the timer that releases it is not asked to be finer than a
/// millisecond.
const MIN_PROBE_DELTA: Duration = Duration::from_millis(1);

/// How late a probe packet may be before its cluster is abandoned. A burst sent late is not at the
/// rate it was meant to be at, and a reading from it would be wrong.
const MAX_PROBE_DELAY: Duration = Duration::from_millis(10);

/// How long a cluster waits to start before it is written off.
const CLUSTER_TIMEOUT: Duration = Duration::from_secs(5);

/// Clusters held at once. Probes are asked for a few at a time and written off after five
/// seconds; if it is ever exceeded the oldest is forgotten.
const CAPACITY: usize = 4;

#[derive(Debug, Clone, Copy)]
struct Cluster {
    created_at: Instant,
    info: ProbeInfo,
    bits_per_second: f64,
    sent_bytes: usize,
    sent_packets: u32,
    started_at: Option<Instant>,
}

/// Decides when each packet of a probe cluster is due.
///
/// A cluster is a number of packets spread over a span so that, as a whole, they go out at the
/// requested rate: at least five of them over at least 15 ms. A packet's due time is the cluster's
/// start plus everything sent so far *at the cluster's rate*, so a packet that is late does not
/// pull the rest of the cluster down with it — the next is due as soon as the schedule says,
/// which may be at once.
///
/// What goes into each slot is not decided here. The pacer fills it, media first and padding for
/// the rest, and reports back what it sent.
///
/// Ported from libwebrtc's `BitrateProber`.
#[derive(Debug)]
pub(crate) struct BitrateProber {
    clusters: VecDeque<Cluster>,
    /// When the next packet of the front cluster is due. `None` while a cluster has not yet been
    /// started, when it is due at once.
    next_probe_time: Option<Instant>,
}

impl BitrateProber {
    pub(crate) fn new() -> Self {
        Self {
            clusters: VecDeque::with_capacity(CAPACITY),
            next_probe_time: None,
        }
    }

    /// Start a cluster, due at once if none is running. A request whose rate is not a positive,
    /// finite number cannot be scheduled and is ignored.
    pub(crate) fn create_cluster(&mut self, now: Instant, request: ProbeRequest) {
        if !request.bits_per_second.is_finite() || request.bits_per_second <= 0.0 {
            return;
        }
        while self.clusters.front().is_some_and(|cluster| {
            now.saturating_duration_since(cluster.created_at) > CLUSTER_TIMEOUT
        }) {
            self.clusters.pop_front();
        }
        if self.clusters.len() == CAPACITY {
            self.clusters.pop_front();
        }
        if self.clusters.is_empty() {
            self.next_probe_time = None;
        }

        let min_bytes = (request.bits_per_second * PROBE_MIN_DURATION.as_secs_f64() / 8.0) as usize;
        self.clusters.push_back(Cluster {
            created_at: now,
            info: ProbeInfo {
                cluster_id: request.cluster_id,
                min_packets: PROBE_MIN_PACKETS,
                min_bytes,
            },
            bits_per_second: request.bits_per_second,
            sent_bytes: 0,
            sent_packets: 0,
            started_at: None,
        });
    }

    /// When the next probe packet is due, or `None` if no cluster is running.
    pub(crate) fn next_probe_time(&self) -> Option<Instant> {
        let front = self.clusters.front()?;
        Some(self.next_probe_time.unwrap_or(front.created_at))
    }

    /// The cluster to send a packet of now, if one is due.
    ///
    /// A cluster whose next packet is more than 10 ms late is abandoned, and the next one is looked
    /// at instead.
    pub(crate) fn current_cluster(&mut self, now: Instant) -> Option<ProbeInfo> {
        if let Some(due) = self.next_probe_time
            && now.saturating_duration_since(due) > MAX_PROBE_DELAY
            && self.clusters.pop_front().is_some()
        {
            // The next cluster starts afresh rather than inheriting a due time already missed.
            self.next_probe_time = None;
        }
        if self.next_probe_time()? > now {
            return None;
        }
        self.clusters.front().map(|cluster| cluster.info)
    }

    /// Give up on the front cluster, because there is nothing to send in it.
    pub(crate) fn abandon_current(&mut self) {
        self.clusters.pop_front();
    }

    /// How many bytes a probe packet at the front cluster's rate should be: enough that two
    /// milliseconds of the cluster fit in it, and never under 200.
    pub(crate) fn recommended_probe_bytes(&self) -> usize {
        let Some(cluster) = self.clusters.front() else {
            return MIN_PROBE_PACKET_BYTES;
        };
        let bytes = 2.0 * cluster.bits_per_second * MIN_PROBE_DELTA.as_secs_f64() / 8.0;
        (bytes as usize).max(MIN_PROBE_PACKET_BYTES)
    }

    /// A packet of `bytes` was sent in the front cluster at `now`.
    pub(crate) fn probe_sent(&mut self, now: Instant, bytes: usize) {
        let Some(cluster) = self.clusters.front_mut() else {
            return;
        };
        let started_at = *cluster.started_at.get_or_insert(now);
        cluster.sent_bytes += bytes;
        cluster.sent_packets += 1;
        // Due when what has been sent would have taken that long at the cluster's rate, measured
        // from the start so the rate holds over the whole cluster however the packets were spaced.
        let schedule = cluster.sent_bytes as f64 * 8.0 / cluster.bits_per_second;
        self.next_probe_time = Some(
            Duration::try_from_secs_f64(schedule)
                .ok()
                .and_then(|schedule| started_at.checked_add(schedule))
                .unwrap_or(started_at),
        );

        if cluster.sent_bytes >= cluster.info.min_bytes
            && cluster.sent_packets >= cluster.info.min_packets
        {
            self.clusters.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: u32, bits_per_second: f64) -> ProbeRequest {
        ProbeRequest {
            cluster_id: id,
            bits_per_second,
        }
    }

    /// Send everything a cluster asks for, as the pacer would, at the instants it names, and
    /// return those instants with the sizes sent.
    fn run(prober: &mut BitrateProber, start: Instant) -> Vec<(Instant, usize)> {
        let mut sent = Vec::new();
        let mut now = start;
        while prober.current_cluster(now).is_some() {
            let size = prober.recommended_probe_bytes();
            prober.probe_sent(now, size);
            sent.push((now, size));
            if let Some(due) = prober.next_probe_time() {
                now = now.max(due);
            }
        }
        sent
    }

    /// 1.8 Mb/s asks for 3 375 bytes in 5 packets at least; sized at 450 bytes — 2 ms of the
    /// cluster each — that is 8 packets, and the rate over them is the rate asked for.
    #[test]
    fn a_cluster_is_five_packets_and_fifteen_milliseconds_at_least() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_800_000.0));

        let sent = run(&mut prober, start);

        assert_eq!(8, sent.len(), "8 × 450 B is the first to pass 3 375 B");
        assert!(sent.iter().all(|&(_, size)| size == 450));
        let span = sent.last().unwrap().0.duration_since(sent[0].0);
        assert!(span >= Duration::from_millis(14), "{span:?}");
        // Seven gaps of 2 ms: 7 × 450 B over 14 ms is 1.8 Mb/s.
        let rate = 7.0 * 450.0 * 8.0 / span.as_secs_f64();
        assert!((rate - 1_800_000.0).abs() < 1_000.0, "{rate}");
        assert_eq!(None, prober.next_probe_time(), "and it is done");
    }

    /// A low rate would make a packet of a few bytes; it is not allowed below 200.
    #[test]
    fn a_probe_packet_is_never_under_200_bytes() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 100_000.0));
        assert_eq!(200, prober.recommended_probe_bytes());
    }

    /// Five packets at least, even where the bytes are met sooner.
    #[test]
    fn a_cluster_is_five_packets_even_at_a_high_rate() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        // 15 ms at 120 kb/s is 225 bytes, met by two packets of 200 B, but five are asked for.
        prober.create_cluster(start, request(1, 120_000.0));
        let sent = run(&mut prober, start);
        assert_eq!(5, sent.len());
    }

    /// The first packet is due at once; each later one when the cluster's rate says.
    #[test]
    fn the_schedule_follows_what_has_been_sent_at_the_rate() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_000_000.0));

        assert_eq!(Some(start), prober.next_probe_time());
        assert!(prober.current_cluster(start).is_some());
        prober.probe_sent(start, 250);
        // 250 B at 1 Mb/s is 2 ms.
        assert_eq!(
            Some(start + Duration::from_millis(2)),
            prober.next_probe_time()
        );
        assert_eq!(
            None,
            prober.current_cluster(start + Duration::from_millis(1))
        );
        assert!(
            prober
                .current_cluster(start + Duration::from_millis(2))
                .is_some()
        );
    }

    /// A probe more than 10 ms late is at the wrong rate: its cluster is dropped and the next one,
    /// if any, takes over.
    #[test]
    fn a_cluster_more_than_ten_milliseconds_late_is_abandoned() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_000_000.0));
        prober.create_cluster(start, request(2, 2_000_000.0));
        prober.probe_sent(start, 250);

        // Due at 2 ms; 12 ms is 10 ms late — at the limit, kept.
        let info = prober
            .current_cluster(start + Duration::from_millis(12))
            .expect("exactly 10 ms late is kept");
        assert_eq!(1, info.cluster_id);

        // 13 ms is 11 ms late.
        let info = prober
            .current_cluster(start + Duration::from_millis(13))
            .expect("the next cluster takes over");
        assert_eq!(2, info.cluster_id);
    }

    /// A rate that is zero, negative or not a number cannot be scheduled: the request is ignored.
    #[test]
    fn a_request_with_no_usable_rate_is_ignored() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        for rate in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            prober.create_cluster(start, request(1, rate));
            assert_eq!(None, prober.next_probe_time(), "{rate}");
            assert!(prober.current_cluster(start).is_none(), "{rate}");
        }
    }

    /// A cluster that nothing was found to fill is dropped rather than waited on.
    #[test]
    fn an_empty_cluster_can_be_abandoned() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_000_000.0));
        prober.abandon_current();
        assert_eq!(None, prober.next_probe_time());
        assert_eq!(None, prober.current_cluster(start));
    }

    /// A cluster that has waited five seconds for the chance to start is stale.
    #[test]
    fn a_cluster_that_never_started_is_forgotten_after_five_seconds() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_000_000.0));
        prober.create_cluster(
            start + Duration::from_millis(5_001),
            request(2, 2_000_000.0),
        );

        let info = prober
            .current_cluster(start + Duration::from_millis(5_001))
            .expect("the new cluster");
        assert_eq!(2, info.cluster_id);
    }

    /// A new cluster is due at once even when the last finished long ago: its due time is not
    /// carried over, or it would be late the moment it began.
    #[test]
    fn a_new_cluster_is_due_at_once_whatever_the_last_one_left_behind() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_000_000.0));
        run(&mut prober, start);

        let later = start + Duration::from_secs(30);
        prober.create_cluster(later, request(2, 1_000_000.0));
        assert_eq!(Some(later), prober.next_probe_time());
        assert!(prober.current_cluster(later).is_some());
    }

    /// Two clusters in a row: the second starts when the first's schedule ends.
    #[test]
    fn a_second_cluster_starts_after_the_first() {
        let start = Instant::now();
        let mut prober = BitrateProber::new();
        prober.create_cluster(start, request(1, 1_000_000.0));
        prober.create_cluster(start, request(2, 2_000_000.0));

        let sent = run(&mut prober, start);
        // 1 Mb/s: 1 875 B in 8 packets of 250. 2 Mb/s: 3 750 B in 8 of 500 B.
        assert_eq!(16, sent.len());
        assert_eq!(None, prober.next_probe_time());
    }
}
