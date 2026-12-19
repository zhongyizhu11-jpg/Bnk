package main

import (
	"testing"
	"time"

	S "github.com/zhongyizhu11-jpg/Bnk/core/scheduler"
)

func TestSilentTCPFlow(t *testing.T) {
	l := &lane{}
	x := &path{active: 2}
	makeFlow := func() *flow {
		return &flow{x: x, l: l, timeout: 10 * time.Millisecond, start: time.Now(), release: func() {}}
	}
	a, b := makeFlow(), makeFlow()
	a.wrote(23, false)
	b.wrote(19, false)
	deadline := time.Now().Add(3 * time.Second)
	for {
		l.Lock()
		blocked := x.until.After(time.Now())
		l.Unlock()
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unresponsive path not suspended")
		}
		time.Sleep(time.Millisecond)
	}
	a.finish(false)
	b.finish(false)
	if x.failures != 2 || x.sentBytes.Load() != 42 || x.packetsOut.Load() != 0 {
		t.Fatal("duplicate or missing count")
	}
}

func TestSilentUDP(t *testing.T) {
	l := &lane{}
	x := &path{}
	makeFlow := func() *flow {
		x.active++
		return &flow{udp: true, x: x, l: l, timeout: time.Hour, release: func() {}}
	}
	for range 4 {
		f := makeFlow()
		f.sent.Store(1)
		f.wrote(12, true)
		if f.timer != nil {
			t.Fatal("UDP write armed response timeout")
		}
		f.finish(false)
	}
	if x.failures != 0 || x.misses != 0 || x.sample.LossPercent != 0 || !x.until.IsZero() || x.observed != 0 || x.packetsOut.Load() != 4 || x.sentBytes.Load() != 48 {
		t.Fatal("silent datagrams must only affect traffic counters")
	}
	for range 2 {
		makeFlow().finish(true)
	}
	if x.failures != 2 || x.until.IsZero() {
		t.Fatal("explicit UDP setup errors must suspend path")
	}
}

func TestPassiveResampling(t *testing.T) {
	now := time.Now()
	a := &path{observed: 1, measuredAt: now.Add(-sampleTTL)}
	b := &path{observed: 1, measuredAt: now.Add(-sampleTTL)}
	l := &lane{mode: S.LowestLatency, paths: []*path{a, b}}
	if l.sampleCandidate(now.Add(-time.Nanosecond)) != nil || l.sampleCandidate(now) != a {
		t.Fatal("sample age boundary")
	}
	l.recordAttempt(0, now)
	next := now.Add(sampleInterval)
	if l.sampleCandidate(next.Add(-time.Nanosecond)) != nil || l.sampleCandidate(next) != b {
		t.Fatal("retry interval or rotation")
	}
	b.active = 1
	a.until = next.Add(time.Hour)
	if l.sampleCandidate(next) != nil {
		t.Fatal("busy or suspended path sampled")
	}
	b.active = 0
	l.mode = S.RoundRobin
	if l.sampleCandidate(next) != nil {
		t.Fatal("non-latency policy changed")
	}
}

func TestWarmupAndResponse(t *testing.T) {
	pool, err := S.New(S.Policy{Mode: S.EWMA})
	if err != nil {
		t.Fatal(err)
	}
	x := &path{sample: S.Sample{ID: "a", Weight: 1}}
	l := &lane{mode: S.EWMA, pool: pool, paths: []*path{x}}
	now := time.Now()
	if l.sampleCandidate(now) != x {
		t.Fatal("missing warmup")
	}
	l.recordAttempt(0, now)
	if l.sampleCandidate(now) != nil {
		t.Fatal("silent warmup retried immediately")
	}
	f := &flow{udp: true, l: l, x: x, start: now}
	f.read(1)
	f.read(2)
	if x.observed != 1 || x.measuredAt.Before(now) || l.sampleCandidate(now.Add(sampleInterval)) != nil {
		t.Fatal("first response should refresh sample once")
	}
}

func TestEmptyTCPConnectionPreservesWarmup(t *testing.T) {
	for _, mode := range []S.Mode{S.LowestLatency, S.LeastResponse, S.EWMA, S.Quality, S.Adaptive} {
		a, b := &path{}, &path{}
		l := &lane{mode: mode, paths: []*path{a, b}}
		now := time.Now()
		l.recordAttempt(0, now)
		a.active++
		ready := &flow{l: l, x: a, start: now, release: func() {}}
		ready.finish(false)
		if l.sampleCandidate(now) != b {
			t.Fatal(mode, "expected second path to warm up")
		}
		l.recordAttempt(1, now)
		b.observed, b.measuredAt = 1, now
		if l.sampleCandidate(now) != a || a.failures != 0 {
			t.Fatal(mode, "empty TCP connection consumed first sample")
		}
		l.recordAttempt(0, now)
		a.active++
		request := &flow{l: l, x: a, start: now, release: func() {}}
		request.sent.Store(1)
		request.finish(false)
		if l.sampleCandidate(now) != nil || a.failures != 1 {
			t.Fatal(mode, "unanswered request must retain retry limit")
		}
	}
}
