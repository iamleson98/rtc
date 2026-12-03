package main

import (
	"fmt"
	"math"
	"sync"
	"time"
)

const (
	freezeWindow     = 30
	audioGapMs       = 60.0
	stalledAfterMs   = 2000.0
	freezeMinExtraMs = 150.0
	freezeMinSamples = 5
)

// freezeTrack is the freeze test over a series of frames (webrtc-stats freezeCount as Chrome applies
// it, video/video_quality_observer2.cc, OnRenderedFrame), and the freezes and frozen time it counts.
type freezeTrack struct {
	freezes    uint64
	freezeMs   float64
	lastFrame  time.Time
	intervals  []float64
	openAdded  float64
	openFreeze bool
}

// recvStats keeps the cumulative counters of one received track (README.md, kind recv). For video,
// frames and the freezes are rendered frames (render.go); arrival counts a frame when its marker
// packet arrives, as the soak always did.
type recvStats struct {
	mu    sync.Mutex
	log   *logger
	media string
	clock float64 // RTP clock rate in kHz

	started         bool
	baseExt, maxExt uint32 // extended sequence numbers (cycles folded in)
	cycles          int
	lastTS          uint32
	tsWraps         int
	packets, frames uint64
	arrivalFrames   uint64
	audioGap        float64
	jitterTicks     float64
	prevTransit     float64
	lastArrival     time.Time
	rendered        freezeTrack
	arrival         freezeTrack
	audioOpenAdded  float64
	stallSeen       bool
	render          *renderModel
}

func newRecvStats(l *logger, media string, clockRate uint32) *recvStats {
	return &recvStats{log: l, media: media, clock: float64(clockRate) / 1000, render: newRenderModel()}
}

// isFreeze: the gap joins the window of the last 30 frame intervals first, freeze gaps included, and
// counts once that window holds five intervals and the gap is at least max(3 x average, average +
// 150 ms), the average rounded down to a whole millisecond. src/stats.rs does the same.
func (r *freezeTrack) isFreeze(gap float64) bool {
	earlier := r.intervals
	if len(earlier) > freezeWindow-1 {
		earlier = earlier[len(earlier)-(freezeWindow-1):]
	}
	n := len(earlier) + 1
	if n < freezeMinSamples {
		return false
	}
	sum := gap
	for _, v := range earlier {
		sum += v
	}
	avg := math.Floor(sum / float64(n))
	return gap >= math.Max(3*avg, avg+freezeMinExtraMs)
}

// frameDone counts one frame; it returns the interval it ended when that interval was a freeze, else 0.
func (r *freezeTrack) frameDone(now time.Time) (froze float64) {
	if !r.lastFrame.IsZero() {
		iv := now.Sub(r.lastFrame).Seconds() * 1000
		if r.isFreeze(iv) {
			froze = iv
			if !r.openFreeze {
				r.freezes++
			}
			r.freezeMs += iv - r.openAdded
		}
		r.intervals = append(r.intervals, iv)
		if len(r.intervals) > freezeWindow {
			r.intervals = r.intervals[1:]
		}
	}
	r.openAdded, r.openFreeze = 0, false
	r.lastFrame = now
	return froze
}

// closeOpen closes the gap still open at now.
func (r *freezeTrack) closeOpen(now time.Time) {
	if r.lastFrame.IsZero() {
		return
	}
	if o := now.Sub(r.lastFrame).Seconds() * 1000; r.isFreeze(o) {
		if !r.openFreeze {
			r.freezes++
			r.openFreeze = true
		}
		r.freezeMs += o - r.openAdded
		r.openAdded = o
	}
}

// onPacket counts one received packet. It returns true when a keyframe should be requested, as a
// decoder would (render.go).
func (r *recvStats) onPacket(now time.Time, seq uint16, ts uint32, marker bool, payload []byte) (pli bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.packets++
	newest := false
	if !r.started {
		r.started, newest = true, true
		r.baseExt, r.maxExt, r.lastTS = uint32(seq), uint32(seq), ts
	} else if d := int16(seq - uint16(r.maxExt)); d > 0 {
		newest = true
		if seq < uint16(r.maxExt) {
			r.cycles++
			r.log.event("wrap", fmt.Sprintf("recv %s seq wrap #%d", r.media, r.cycles))
		}
		r.maxExt += uint32(d)
	}
	if newest {
		if ts < r.lastTS && int32(ts-r.lastTS) > 0 {
			r.tsWraps++
			r.log.event("wrap", fmt.Sprintf("recv %s ts wrap #%d", r.media, r.tsWraps))
		}
		if !r.lastArrival.IsZero() && (r.media == "audio" || ts != r.lastTS) {
			arrival := now.Sub(r.lastArrival).Seconds() * 1000 * r.clock
			dev := math.Abs(arrival - float64(int32(ts-r.lastTS)))
			r.jitterTicks += (dev - r.jitterTicks) / 16
		}
		r.lastTS = ts
	}
	if r.media == "audio" {
		r.frames++
		if !r.lastArrival.IsZero() {
			if g := now.Sub(r.lastArrival).Seconds() * 1000; g > audioGapMs {
				r.audioGap += g - r.audioOpenAdded
			}
		}
		r.audioOpenAdded = 0
	} else {
		if marker {
			r.arrivalFrames++
			if newest {
				if ms := r.arrival.frameDone(now); ms > 0 && r.log != nil {
					r.log.event("freeze", fmt.Sprintf("arrival %d", int64(ms)))
				}
			}
		}
		rendered, key := r.render.onPacket(now, seq, ts, marker, payload)
		if rendered {
			r.frames++
			if ms := r.rendered.frameDone(now); ms > 0 && r.log != nil {
				r.log.event("freeze", fmt.Sprintf("rendered %d", int64(ms)))
			}
		}
		pli = key
	}
	if !r.lastArrival.IsZero() && now.Sub(r.lastArrival).Seconds()*1000 > stalledAfterMs {
		r.stallSeen = true
	}
	r.lastArrival = now
	return pli
}

// onTick runs the decoder's timers, called at least every renderTickEvery. It returns true when a
// keyframe should be requested.
func (r *recvStats) onTick(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.media == "video" && r.render.onTick(now)
}

// snapshot closes the gaps still open at now and returns the recv line fields.
func (r *recvStats) snapshot(now time.Time, nack, pli uint32, rtt any) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.media == "audio" && !r.lastArrival.IsZero() {
		if o := now.Sub(r.lastArrival).Seconds() * 1000; o > audioGapMs {
			r.audioGap += o - r.audioOpenAdded
			r.audioOpenAdded = o
		}
	}
	if r.media == "video" {
		r.rendered.closeOpen(now)
		r.arrival.closeOpen(now)
	}
	expected := uint64(r.maxExt-r.baseExt) + 1
	var lost uint64
	if r.started && expected > r.packets {
		lost = expected - r.packets
	}
	// Stalled: no media for more than 2 s at some point since the previous report.
	stalled := r.started && (r.stallSeen || now.Sub(r.lastArrival).Seconds()*1000 > stalledAfterMs)
	r.stallSeen = false
	out := map[string]any{
		"media": r.media, "group": "impaired", "frames": r.frames, "freezes": r.rendered.freezes,
		"freeze_ms": int64(r.rendered.freezeMs), "packets": r.packets, "lost": lost, "nack": nack, "pli": pli,
		"jitter_ms": round1(r.jitterTicks / r.clock), "rtt_ms": rtt, "audio_gap_ms": int64(r.audioGap),
		"stalled": stalled,
	}
	if r.media == "video" {
		out["arrival_frames"] = r.arrivalFrames
		out["arrival_freezes"] = r.arrival.freezes
		out["arrival_freeze_ms"] = int64(r.arrival.freezeMs)
	}
	return out
}
