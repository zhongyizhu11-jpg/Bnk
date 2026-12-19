// Package scheduler selects a healthy path for each new flow.
// Use separate pools for independently measured TCP and UDP routes.
package scheduler

import (
	"errors"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

type Mode int

const (
	RoundRobin Mode = iota
	WeightedRoundRobin
	SmoothWeighted
	Random
	WeightedRandom
	LeastConnections
	WeightedLeastConnections
	LeastLoad
	LowestLatency
	LeastResponse
	ConsistentHash
	Rendezvous
	DestinationHash
	FiveTupleHash
	EWMA
	Quality
	Priority
	Adaptive
)

// UsesLatency reports whether passive response samples affect selection.
func (m Mode) UsesLatency() bool {
	return m == LowestLatency || m == LeastResponse || m == EWMA || m == Quality || m == Adaptive
}

type Flow struct {
	Source, Destination netip.AddrPort
	Network             string
}
type Sample struct {
	ID                                                 string
	Healthy                                            bool
	Weight, Priority                                   int
	Latency, Jitter, LossPercent, Mbps, Response, Load float64
}
type Policy struct {
	Mode     Mode
	Weights  [4]float64
	Margin   float64
	Cooldown time.Duration
}
type node struct {
	Sample
	active   int
	smooth   int64
	average  float64
	measured bool
}
type point struct {
	pos  uint64
	path *node
}
type Pool struct {
	ring []point
	sync.Mutex
	policy   Policy
	nodes    map[string]*node
	list     []*node
	sessions map[Flow]*node
	cursor   uint64
	last     *node
	switched time.Time
}

func valid(x float64) bool { return x >= 0 && !math.IsInf(x, 0) }

var ErrInvalid = errors.New("invalid policy, sample or flow")
var ErrOffline = errors.New("no healthy path")

func New(p Policy) (*Pool, error) {
	if p.Mode < 0 || p.Mode > Adaptive || !valid(p.Margin) || p.Cooldown < 0 {
		return nil, ErrInvalid
	}
	if p.Weights == [4]float64{} {
		p.Weights = [4]float64{.4, .25, .2, .15}
	}
	sum := 0.0
	for _, v := range p.Weights {
		if !valid(v) {
			return nil, ErrInvalid
		}
		sum += v
	}
	if !valid(sum) {
		return nil, ErrInvalid
	}
	for i := range p.Weights {
		p.Weights[i] /= sum
	}
	return &Pool{policy: p, nodes: map[string]*node{}, sessions: map[Flow]*node{}}, nil
}

// Replace validates the complete snapshot before committing it.
// Removed paths drain existing sessions. An explicit failure invalidates them.
func (p *Pool) Replace(samples []Sample) error {
	return p.refresh(samples, "", true)
}

// Refresh updates health and load, applying EWMA only to the newly observed path.
// An empty measuredID means no new latency measurement is available.
func (p *Pool) Refresh(samples []Sample, measuredID string) error {
	return p.refresh(samples, measuredID, false)
}

func (p *Pool) refresh(samples []Sample, measuredID string, full bool) error {
	seen := map[string]bool{}
	for _, s := range samples {
		if s.ID == "" || seen[s.ID] || s.Weight < 1 || s.Weight > 10000 || s.LossPercent > 100 || s.Load > 1 {
			return ErrInvalid
		}
		seen[s.ID] = true
		for _, x := range []float64{s.Latency, s.Jitter, s.LossPercent, s.Mbps, s.Response, s.Load} {
			if !valid(x) || x > 1e12 {
				return ErrInvalid
			}
		}
	}
	p.Lock()
	defer p.Unlock()
	next := map[string]*node{}
	oldList := p.list
	p.list = nil
	for _, s := range samples {
		n := p.nodes[s.ID]
		if n == nil {
			n = &node{}
		}
		if s.LossPercent == 100 {
			s.Healthy = false
		}
		if s.Healthy {
			if full || s.ID == measuredID {
				if n.measured {
					n.average = .8*n.average + .2*s.Latency
				} else {
					n.average = s.Latency
					n.measured = true
				}
			}
			p.list = append(p.list, n)
		} else {
			n.smooth = 0
		}
		n.Sample = s
		next[s.ID] = n
	}
	p.nodes = next
	if p.policy.Mode == ConsistentHash && !slices.Equal(oldList, p.list) {
		p.ring = nil
		for _, n := range p.list {
			for i := 0; i < 64; i++ {
				p.ring = append(p.ring, point{hash(n.ID, strconv.Itoa(i)), n})
			}
		}
		sort.Slice(p.ring, func(i, j int) bool { return p.ring[i].pos < p.ring[j].pos })
	}
	for f, n := range p.sessions {
		if cur := next[n.ID]; cur != nil && !cur.Healthy {
			n.active--
			delete(p.sessions, f)
		}
	}
	return nil
}
func hash(a, b string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(a))
	h.Write([]byte{0})
	h.Write([]byte(b))
	x := h.Sum64()
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ (x >> 31)
}
func (p *Pool) cost(n *node) float64 {
	// A missing response is not a zero-millisecond measurement. Reserve can
	// still explicitly sample this path, and it remains eligible as fallback.
	if p.policy.Mode.UsesLatency() && !n.measured {
		return math.MaxFloat64
	}
	w := p.policy.Weights
	switch p.policy.Mode {
	case LeastConnections:
		return float64(n.active)
	case WeightedLeastConnections:
		return float64(n.active+1) / float64(n.Weight)
	case LeastLoad:
		return n.Load
	case LowestLatency:
		return n.Latency
	case LeastResponse:
		return n.Response
	case EWMA:
		return n.average
	case Priority:
		return float64(n.Priority)
	}
	q := 100 * (w[0]*min(n.Latency/250, 1) + w[1]*min(n.LossPercent/10, 1) + w[2]*min(n.Jitter/50, 1) + w[3]*100/(100+n.Mbps))
	if p.policy.Mode == Adaptive {
		return q + .1*n.average + 25*n.Load + float64(n.active)/float64(n.Weight)
	}
	return q
}
func (p *Pool) pick(f Flow) *node {
	a := p.list
	mode := p.policy.Mode
	switch mode {
	case Random:
		return a[rand.IntN(len(a))]
	case RoundRobin:
		i := p.cursor % uint64(len(a))
		p.cursor++
		return a[i]
	case WeightedRoundRobin, WeightedRandom, SmoothWeighted:
		total := int64(0)
		best := a[0]
		for _, n := range a {
			total += int64(n.Weight)
			if mode == SmoothWeighted {
				n.smooth += int64(n.Weight)
				if n.smooth > best.smooth {
					best = n
				}
			}
		}
		if mode == SmoothWeighted {
			best.smooth -= total
			return best
		}
		var k int64
		if mode == WeightedRandom {
			k = rand.Int64N(total)
		} else {
			k = int64(p.cursor % uint64(total))
			p.cursor++
		}
		for _, n := range a {
			k -= int64(n.Weight)
			if k < 0 {
				return n
			}
		}
	case DestinationHash, FiveTupleHash, ConsistentHash, Rendezvous:
		key := f.Destination.Addr().String()
		if mode == FiveTupleHash {
			key = f.Network + "|" + f.Source.String() + "|" + f.Destination.String()
		}
		if mode == DestinationHash || mode == FiveTupleHash {
			return a[hash(key, "")%uint64(len(a))]
		}
		best := a[0]
		var high uint64
		if mode == Rendezvous {
			for _, n := range a {
				if x := hash(key, n.ID); x > high {
					high = x
					best = n
				}
			}
			return best
		}
		target := hash(key, "")
		i := sort.Search(len(p.ring), func(i int) bool { return p.ring[i].pos >= target })
		return p.ring[i%len(p.ring)].path
	}
	best := a[0]
	for _, n := range a[1:] {
		if p.cost(n) < p.cost(best) {
			best = n
		}
	}
	if mode == Quality || mode == Adaptive || mode == EWMA || mode == LowestLatency {
		old := p.last
		if old != nil && (old.measured || !best.measured) && old.Healthy && p.nodes[old.ID] == old && (time.Since(p.switched) < p.policy.Cooldown || p.cost(old)-p.cost(best) <= p.policy.Margin) {
			return old
		}
		if old != best {
			p.last = best
			p.switched = time.Now()
		}
	}
	return best
}
func (p *Pool) Acquire(f Flow) (string, error) {
	if !f.Source.IsValid() || !f.Destination.IsValid() || (f.Network != "tcp" && f.Network != "udp") {
		return "", ErrInvalid
	}
	p.Lock()
	defer p.Unlock()
	if n := p.sessions[f]; n != nil {
		return n.ID, nil
	}
	if len(p.list) == 0 {
		return "", ErrOffline
	}
	if len(p.sessions) >= 65536 {
		return "", errors.New("session limit")
	}
	n := p.pick(f)
	n.active++
	p.sessions[f] = n
	return n.ID, nil
}
func (p *Pool) Release(f Flow) {
	p.Lock()
	defer p.Unlock()
	if n := p.sessions[f]; n != nil {
		n.active--
		delete(p.sessions, f)
	}
}

// Reserve is for callers such as sing-box that already own the session lifetime.
// It counts parallel sockets independently even if a five-tuple is reused.
func (p *Pool) Reserve(f Flow, warmup string) (string, func(), error) {
	if !f.Source.IsValid() || !f.Destination.IsValid() || (f.Network != "tcp" && f.Network != "udp") {
		return "", nil, ErrInvalid
	}
	p.Lock()
	defer p.Unlock()
	if len(p.list) == 0 {
		return "", nil, ErrOffline
	}
	n := p.nodes[warmup]
	if n == nil || !n.Healthy {
		n = p.pick(f)
	}
	n.active++
	return n.ID, sync.OnceFunc(func() { p.Lock(); n.active--; p.Unlock() }), nil
}
