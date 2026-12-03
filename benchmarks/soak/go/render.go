package main

import "time"

// What a browser does with the video RTP a track receives: the packet store, frame assembly, VP8
// decode order, the keyframe requests and the rendered frame, after libwebrtc (VideoReceiveStream2,
// RtpVideoStreamReceiver2, the VP8 reference finder and the frame buffer, with Chrome's 1000 ms of
// NACK history). Jitter-buffer playout smoothing is not modelled: every packet that lets frames
// decode renders one frame at once. src/render.rs does the same; the shared vectors are
// testdata/render_cases.json.

const (
	storeCap           = 4096
	keyframeWaitNeeded = 1000 * time.Millisecond
	keyframeWait       = 3000 * time.Millisecond
	activeWithin       = 5000 * time.Millisecond
	keyRecent          = 1000 * time.Millisecond
	renderTickEvery    = 50 * time.Millisecond
)

// vp8Descriptor reads the fields of a VP8 payload descriptor (RFC 7741) the model needs; a packet too
// short to parse is neither first nor key.
func vp8Descriptor(p []byte) (first, key bool) {
	if len(p) == 0 {
		return false, false
	}
	b0 := p[0]
	i := 1
	if b0&0x80 != 0 {
		if len(p) < 2 {
			return false, false
		}
		b1 := p[1]
		i = 2
		if b1&0x80 != 0 {
			if len(p) <= i {
				return false, false
			}
			if p[i]&0x80 != 0 {
				i += 2
			} else {
				i++
			}
		}
		if b1&0x40 != 0 {
			i++
		}
		if b1&0x30 != 0 {
			i++
		}
	}
	if len(p) <= i {
		return false, false
	}
	first = b0&0x10 != 0 && b0&0x0f == 0
	return first, first && p[i]&1 == 0
}

type renderPkt struct {
	ts                 uint32
	first, key, marker bool
}

type renderFrame struct {
	last int64
	key  bool
}

type renderModel struct {
	store    map[int64]renderPkt
	complete map[int64]renderFrame // by first sequence number

	haveHighest    bool
	highest        uint16
	highestExt     int64
	haveLast       bool
	last           int64
	keyframeNeeded bool
	firstReqSent   bool
	started        time.Time
	lastDecode     time.Time
	lastTimeout    time.Time
	lastPacket     time.Time
	lastKey        time.Time
	haveKeyTS      bool
	keyTS          uint32
}

func newRenderModel() *renderModel {
	return &renderModel{store: map[int64]renderPkt{}, complete: map[int64]renderFrame{}, keyframeNeeded: true}
}

func (m *renderModel) wait() time.Duration {
	if m.keyframeNeeded {
		return keyframeWaitNeeded
	}
	return keyframeWait
}

func latest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

// onTick is VideoReceiveStream2::OnDecodableFrameTimeout: when the timer is due it re-arms, and asks
// for a keyframe if the stream is active and no keyframe is arriving.
func (m *renderModel) onTick(now time.Time) (keyRequest bool) {
	if m.started.IsZero() {
		m.started = now
	}
	if now.Before(latest(m.started, m.lastDecode, m.lastTimeout).Add(m.wait())) {
		return false
	}
	m.lastTimeout = now
	active := !m.lastPacket.IsZero() && now.Sub(m.lastPacket) <= activeWithin
	keyRecentlyArrived := !m.lastKey.IsZero() && now.Sub(m.lastKey) < keyRecent
	return active && !keyRecentlyArrived
}

// nackListMax is libwebrtc's kMaxNackPackets: a jump that leaves more packets than this to ask for
// clears the NACK list and asks for a keyframe at once (NackRequester::AddPacketsToNack).
const nackListMax = 1000

func (m *renderModel) onPacket(now time.Time, seq uint16, ts uint32, marker bool, payload []byte) (rendered, keyRequest bool) {
	keyRequest = m.onTick(now)
	m.lastPacket = now
	var ext int64
	if !m.haveHighest {
		m.haveHighest, m.highest, m.highestExt = true, seq, int64(seq)
		ext = int64(seq)
	} else {
		d := int64(int16(seq - m.highest))
		ext = m.highestExt + d
		if d > 0 {
			m.highest, m.highestExt = seq, ext
			if d-1 > nackListMax {
				keyRequest = true
			}
		}
	}
	first, key := vp8Descriptor(payload)
	if first && key {
		m.haveKeyTS, m.keyTS = true, ts
	}
	if m.haveKeyTS && m.keyTS == ts {
		m.lastKey = now
	}
	if _, dup := m.store[ext]; dup || (m.haveLast && ext <= m.last) {
		return false, keyRequest
	}
	m.store[ext] = renderPkt{ts: ts, first: first, key: key, marker: marker}
	for len(m.store) > storeCap {
		oldest := ext
		for k := range m.store {
			if k < oldest {
				oldest = k
			}
		}
		delete(m.store, oldest)
	}
	if f, l, k, ok := m.assemble(ext); ok {
		if !m.haveLast && !k && !m.firstReqSent {
			m.firstReqSent, keyRequest = true, true
		}
		if _, have := m.complete[f]; !have {
			m.complete[f] = renderFrame{last: l, key: k}
		}
	}
	for {
		last, ok := m.nextDecodable()
		if !ok {
			break
		}
		m.haveLast, m.last = true, last
		m.keyframeNeeded = false
		m.lastDecode = now
		for f := range m.complete {
			if f <= last {
				delete(m.complete, f)
			}
		}
		for k := range m.store {
			if k <= last {
				delete(m.store, k)
			}
		}
		rendered = true
	}
	return rendered, keyRequest
}

// assemble finds the complete frame holding the packet at ext: first and last sequence number, key.
func (m *renderModel) assemble(ext int64) (first, last int64, key, ok bool) {
	ts := m.store[ext].ts
	first = ext
	for !m.store[first].first {
		first--
		if p, have := m.store[first]; !have || p.ts != ts {
			return 0, 0, false, false
		}
	}
	last = ext
	for !m.store[last].marker {
		last++
		if p, have := m.store[last]; !have || p.ts != ts {
			return 0, 0, false, false
		}
	}
	return first, last, m.store[first].key, true
}

func (m *renderModel) nextDecodable() (last int64, ok bool) {
	if m.haveLast {
		if f, have := m.complete[m.last+1]; have {
			return f.last, true
		}
	}
	oldest, found := int64(0), false
	for first, f := range m.complete {
		if f.key && (!m.haveLast || first > m.last) && (!found || first < oldest) {
			oldest, found = first, true
		}
	}
	if found {
		return m.complete[oldest].last, true
	}
	return 0, false
}
