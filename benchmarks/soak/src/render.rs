//! What a browser does with the video RTP a track receives: the packet store, frame assembly,
//! VP8 decode order, the keyframe requests and the rendered frame, after libwebrtc
//! (VideoReceiveStream2, RtpVideoStreamReceiver2, the VP8 reference finder and the frame buffer,
//! with Chrome's 1000 ms of NACK history). Jitter-buffer playout smoothing is not modelled: every
//! packet that lets frames decode renders one frame at once. Mirrors `../go/render.go`; keep the two
//! in step. The shared vectors are `../testdata/render_cases.json`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const STORE_CAP: usize = 4096;
const KEYFRAME_WAIT_REQUIRED: Duration = Duration::from_millis(1000);
const KEYFRAME_WAIT: Duration = Duration::from_millis(3000);
const ACTIVE_WITHIN: Duration = Duration::from_millis(5000);
const KEY_RECENT: Duration = Duration::from_millis(1000);
/// libwebrtc's `kMaxNackPackets`: a jump that leaves more packets than this to ask for clears the
/// NACK list and asks for a keyframe at once (NackRequester::AddPacketsToNack).
const NACK_LIST_MAX: i64 = 1000;

/// The fields of a VP8 payload descriptor (RFC 7741) the model needs.
struct Vp8 {
    first: bool,
    key: bool,
}

fn parse_vp8(p: &[u8]) -> Vp8 {
    let none = Vp8 {
        first: false,
        key: false,
    };
    let Some(&b0) = p.first() else { return none };
    let mut i = 1;
    if b0 & 0x80 != 0 {
        let Some(&b1) = p.get(1) else { return none };
        i = 2;
        if b1 & 0x80 != 0 {
            let Some(&pid) = p.get(i) else { return none };
            i += if pid & 0x80 != 0 { 2 } else { 1 };
        }
        if b1 & 0x40 != 0 {
            i += 1;
        }
        if b1 & 0x30 != 0 {
            i += 1;
        }
    }
    let Some(&h) = p.get(i) else { return none };
    let first = b0 & 0x10 != 0 && b0 & 0x0f == 0;
    Vp8 {
        first,
        key: first && h & 1 == 0,
    }
}

struct Pkt {
    ts: u32,
    first: bool,
    key: bool,
    marker: bool,
}

#[derive(Default)]
pub struct Output {
    /// One or more frames decoded: one frame is rendered.
    pub rendered: bool,
    pub key_request: bool,
}

#[derive(Default)]
pub struct Render {
    store: BTreeMap<i64, Pkt>,
    /// Complete frames by first sequence number: (last sequence number, key).
    complete: BTreeMap<i64, (i64, bool)>,
    highest: Option<(u16, i64)>,
    last: Option<i64>,
    keyframe_required: bool,
    first_request_sent: bool,
    started: Option<Instant>,
    last_decode: Option<Instant>,
    last_timeout: Option<Instant>,
    last_packet: Option<Instant>,
    last_key: Option<Instant>,
    key_ts: Option<u32>,
}

impl Render {
    pub fn new() -> Self {
        Self {
            keyframe_required: true,
            ..Self::default()
        }
    }

    /// The next time `on_tick` has something to do (for the loop's wait), once the track is started.
    pub fn next_deadline(&self) -> Option<Instant> {
        Some(self.timer_start()? + self.wait())
    }

    fn wait(&self) -> Duration {
        if self.keyframe_required {
            KEYFRAME_WAIT_REQUIRED
        } else {
            KEYFRAME_WAIT
        }
    }

    fn timer_start(&self) -> Option<Instant> {
        [self.started, self.last_decode, self.last_timeout]
            .into_iter()
            .flatten()
            .max()
    }

    /// VideoReceiveStream2::OnDecodableFrameTimeout: when the timer is due it re-arms, and asks for
    /// a keyframe if the stream is active and no keyframe is arriving.
    pub fn on_tick(&mut self, now: Instant) -> bool {
        self.started.get_or_insert(now);
        let Some(due) = self.next_deadline() else {
            return false;
        };
        if now < due {
            return false;
        }
        self.last_timeout = Some(now);
        let active = self.last_packet.is_some_and(|t| now - t <= ACTIVE_WITHIN);
        let key_recent = self.last_key.is_some_and(|t| now - t < KEY_RECENT);
        active && !key_recent
    }

    pub fn on_packet(
        &mut self,
        now: Instant,
        seq: u16,
        ts: u32,
        marker: bool,
        payload: &[u8],
    ) -> Output {
        let mut out = Output {
            key_request: self.on_tick(now),
            ..Output::default()
        };
        self.last_packet = Some(now);
        let ext = match self.highest {
            None => {
                self.highest = Some((seq, seq as i64));
                seq as i64
            }
            Some((h, h_ext)) => {
                let d = seq.wrapping_sub(h) as i16 as i64;
                if d > 0 {
                    self.highest = Some((seq, h_ext + d));
                    if d - 1 > NACK_LIST_MAX {
                        out.key_request = true;
                    }
                }
                h_ext + d
            }
        };
        let v = parse_vp8(payload);
        if v.first && v.key {
            self.key_ts = Some(ts);
        }
        if self.key_ts == Some(ts) {
            self.last_key = Some(now);
        }
        if self.last.is_some_and(|l| ext <= l) || self.store.contains_key(&ext) {
            return out;
        }
        self.store.insert(
            ext,
            Pkt {
                ts,
                first: v.first,
                key: v.key,
                marker,
            },
        );
        while self.store.len() > STORE_CAP {
            self.store.pop_first();
        }
        if let Some((first, last, key)) = self.assemble(ext) {
            if self.last.is_none() && !key && !self.first_request_sent {
                self.first_request_sent = true;
                out.key_request = true;
            }
            self.complete.entry(first).or_insert((last, key));
        }
        let mut decoded = false;
        while let Some((last_seq, _)) = self.next_decodable() {
            self.last = Some(last_seq);
            self.keyframe_required = false;
            self.last_decode = Some(now);
            self.complete.retain(|&f, _| f > last_seq);
            self.store = self.store.split_off(&(last_seq + 1));
            decoded = true;
        }
        out.rendered = decoded;
        out
    }

    /// The complete frame holding the packet at `ext`: (first seq, last seq, key).
    fn assemble(&self, ext: i64) -> Option<(i64, i64, bool)> {
        let ts = self.store.get(&ext)?.ts;
        let mut first = ext;
        while !self.store[&first].first {
            first -= 1;
            if self.store.get(&first).is_none_or(|p| p.ts != ts) {
                return None;
            }
        }
        let mut last = ext;
        while !self.store[&last].marker {
            last += 1;
            if self.store.get(&last).is_none_or(|p| p.ts != ts) {
                return None;
            }
        }
        Some((first, last, self.store[&first].key))
    }

    fn next_decodable(&self) -> Option<(i64, bool)> {
        if let Some(l) = self.last
            && let Some(&(last, key)) = self.complete.get(&(l + 1))
        {
            return Some((last, key));
        }
        let after = self.last.unwrap_or(i64::MIN);
        self.complete
            .range(after + 1..)
            .find(|(_, (_, key))| *key)
            .map(|(_, &(last, key))| (last, key))
    }
}
