package main

import (
	"testing"
	"time"
)

func TestSilentFlow(t *testing.T) {
	l := &lane{}
	x := &path{}
	makeFlow := func() *flow {
		return &flow{x: x, l: l, timeout: 10 * time.Millisecond, start: time.Now(), release: func() {}}
	}
	a, b := makeFlow(), makeFlow()
	a.wrote(23, true)
	b.wrote(19, true)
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
	if x.failures != 2 || x.sentBytes.Load() != 42 || x.packetsOut.Load() != 2 {
		t.Fatal("duplicate or missing count")
	}
}
