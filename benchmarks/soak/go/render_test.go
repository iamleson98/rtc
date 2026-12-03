package main

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
	"time"
)

// TestSharedVectors runs testdata/render_cases.json, shared with src/stats.rs: packets and ticks
// in, rendered frames, freezes, keyframe requests and the arrival counts out.
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/render_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name  string `json:"name"`
		Steps []struct {
			TMs        int64   `json:"t_ms"`
			Seq        *uint16 `json:"seq"`
			TS         uint32  `json:"ts"`
			Marker     bool    `json:"marker"`
			PayloadHex string  `json:"payload_hex"`
		} `json:"steps"`
		Expect struct {
			Frames        uint64  `json:"frames"`
			Freezes       uint64  `json:"freezes"`
			FreezeMs      int64   `json:"freeze_ms"`
			KeyRequests   []int64 `json:"key_requests"`
			ArrivalFrames uint64  `json:"arrival_frames"`
			ArrivalFreeze uint64  `json:"arrival_freezes"`
		} `json:"expect"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	log, err := newLogger(os.DevNull, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		r := newRecvStats(log, "video", 90000)
		base := time.Now()
		requests := []int64{}
		for _, s := range c.Steps {
			now := base.Add(time.Duration(s.TMs) * time.Millisecond)
			asked := false
			if s.Seq == nil {
				asked = r.onTick(now)
			} else {
				payload, err := hex.DecodeString(s.PayloadHex)
				if err != nil {
					t.Fatal(err)
				}
				asked = r.onPacket(now, *s.Seq, s.TS, s.Marker, payload)
			}
			if asked {
				requests = append(requests, s.TMs)
			}
		}
		e := c.Expect
		if r.frames != e.Frames || r.rendered.freezes != e.Freezes || int64(math.Round(r.rendered.freezeMs)) != e.FreezeMs {
			t.Errorf("%s: frames %d freezes %d freeze_ms %.0f, want %d %d %d", c.Name, r.frames, r.rendered.freezes, r.rendered.freezeMs, e.Frames, e.Freezes, e.FreezeMs)
		}
		if e.KeyRequests == nil {
			e.KeyRequests = []int64{}
		}
		if !reflect.DeepEqual(requests, e.KeyRequests) {
			t.Errorf("%s: keyframe requests %v, want %v", c.Name, requests, e.KeyRequests)
		}
		if r.arrivalFrames != e.ArrivalFrames || r.arrival.freezes != e.ArrivalFreeze {
			t.Errorf("%s: arrival frames %d freezes %d, want %d %d", c.Name, r.arrivalFrames, r.arrival.freezes, e.ArrivalFrames, e.ArrivalFreeze)
		}
	}
}
