package scheduler

import (
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func flow(i int) Flow {
	return Flow{netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), uint16(i+1)), netip.MustParseAddrPort("[2001:db8::1]:443"), "udp"}
}
func samples() []Sample {
	return []Sample{{ID: "a", Healthy: true, Weight: 1, Latency: 80, Response: 90, Load: .9, Priority: 2}, {ID: "b", Healthy: true, Weight: 3, Latency: 10, Response: 20, Load: .3, Priority: 1}}
}
func TestModes(t *testing.T) {
	for m := RoundRobin; m <= Adaptive; m++ {
		p, e := New(Policy{Mode: m})
		if e != nil {
			t.Fatal(e)
		}
		s := samples()
		if p.Replace(s) != nil {
			t.Fatal(m)
		}
		counts := map[string]int{}
		for i := 0; i < 400; i++ {
			f := flow(i)
			id, e := p.Acquire(f)
			again, _ := p.Acquire(f)
			if e != nil || again != id {
				t.Fatal(m)
			}
			counts[id]++
		}
		switch m {
		case RoundRobin, LeastConnections:
			if counts["b"] != 200 {
				t.Fatal(m, counts)
			}
		case WeightedRoundRobin, SmoothWeighted, WeightedLeastConnections:
			if counts["b"] != 300 {
				t.Fatal(m, counts)
			}
		case LowestLatency, LeastLoad, LeastResponse, EWMA, Quality, Priority:
			if counts["b"] != 400 {
				t.Fatal(m, counts)
			}
		case ConsistentHash, Rendezvous, DestinationHash:
			if len(counts) != 1 {
				t.Fatal(m)
			}
		case Random, WeightedRandom, FiveTupleHash, Adaptive:
			if len(counts) != 2 {
				t.Fatal(m)
			}
		}
		s[1].Healthy = false
		p.Replace(s)
		if id, _ := p.Acquire(flow(1)); id != "a" {
			t.Fatal(m)
		}
		s[0].Healthy = false
		p.Replace(s)
		if _, e := p.Acquire(flow(2)); e != ErrOffline {
			t.Fatal(m)
		}
	}
}
func TestDrain(t *testing.T) {
	p, _ := New(Policy{Mode: LowestLatency, Cooldown: time.Hour})
	s := samples()
	p.Replace(s)
	p.Acquire(flow(0))
	s[0].Latency = 1
	p.Replace(s)
	if id, _ := p.Acquire(flow(1)); id != "b" {
		t.Fatal("cooldown")
	}
	s[1].Latency = math.NaN()
	if p.Replace(s) != ErrInvalid {
		t.Fatal("invalid accepted")
	}
	if id, _ := p.Acquire(flow(2)); id != "b" {
		t.Fatal("rollback")
	}
	p.Replace(s[:1])
	if id, _ := p.Acquire(flow(0)); id != "b" {
		t.Fatal("drain")
	}
	p.Release(flow(0))
	if id, _ := p.Acquire(flow(0)); id != "a" {
		t.Fatal("release")
	}
}
func TestConcurrent(t *testing.T) {
	p, _ := New(Policy{Mode: SmoothWeighted})
	p.Replace(samples())
	var w sync.WaitGroup
	for i := 0; i < 100; i++ {
		w.Add(1)
		go func() { defer w.Done(); p.Replace(samples()); p.Acquire(flow(i)); p.Release(flow(i)) }()
	}
	w.Wait()
	if len(p.sessions) != 0 {
		t.Fatal("leak")
	}
}

func TestParallelReservations(t *testing.T) {
	p, _ := New(Policy{Mode: LeastConnections})
	s := samples()
	if err := p.Refresh(s, "a"); err != nil {
		t.Fatal(err)
	}
	s[0].Latency = 900
	p.Refresh(s, "b")
	if p.nodes["a"].average != 80 {
		t.Fatal("unrelated samples changed EWMA")
	}
	first, done, _ := p.Reserve(flow(1), "")
	second, close2, _ := p.Reserve(flow(1), "")
	if first == second {
		t.Fatal("lost concurrent reservation")
	}
	done()
	done()
	close2()
	if p.nodes[first].active != 0 || p.nodes[second].active != 0 {
		t.Fatal("leak")
	}
}

func TestMissingLatencyIsNotFast(t *testing.T) {
	for _, mode := range []Mode{LowestLatency, LeastResponse, Quality, EWMA, Adaptive} {
		p, err := New(Policy{Mode: mode, Cooldown: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		s := samples()
		s[0].Latency, s[0].Response = 0, 0
		if err := p.Refresh(s, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Acquire(flow(0)); err != nil {
			t.Fatal(err)
		}
		if err := p.Refresh(s, "b"); err != nil {
			t.Fatal(err)
		}
		if id, err := p.Acquire(flow(1)); err != nil || id != "b" {
			t.Fatal(mode, id, err)
		}
		id, release, err := p.Reserve(flow(2), "a")
		if err != nil || id != "a" {
			t.Fatal(mode, id, err)
		}
		release()
		if id, _ := p.Acquire(flow(0)); id != "a" {
			t.Fatal("live session moved")
		}
	}
}
