// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	S "github.com/zhongyizhu11-jpg/Bnk/core/scheduler"
)

type options struct {
	ResponseTimeout int        `json:"response_timeout,omitempty"`
	Tags            []string   `json:"outbounds"`
	Weights         []int      `json:"weights"`
	TCP             S.Mode     `json:"tcp"`
	UDP             S.Mode     `json:"udp"`
	Quality         [4]float64 `json:"quality"`
	Cooldown        int        `json:"cooldown"`
}
type group struct {
	outbound.Adapter
	manager  adapter.OutboundManager
	opts     options
	pools    map[string]*lane
	listener net.Listener
}
type lane struct {
	sync.Mutex
	mode       S.Mode
	pool       *S.Pool
	paths      []*path
	live       map[*flow]string
	nextSample time.Time
	cursor     int
}
type path struct {
	sentBytes, receivedBytes, packetsOut, packetsIn atomic.Uint64
	out                                             adapter.Outbound
	sample                                          S.Sample
	active                                          int
	count, failures, observed                       int64
	misses                                          int
	until, measuredAt, attemptedAt                   time.Time
}

func newGroup(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts options) (adapter.Outbound, error) {
	if opts.ResponseTimeout < 0 || opts.ResponseTimeout > 120 || tag != "balance" || len(opts.Tags) < 2 || len(opts.Tags) > 16 || len(opts.Tags) != len(opts.Weights) || opts.Cooldown < 0 || opts.Cooldown > 600 {
		return nil, S.ErrInvalid
	}
	g := &group{Adapter: outbound.NewAdapter("iwan_pool", tag, []string{"tcp", "udp"}, opts.Tags), manager: service.FromContext[adapter.OutboundManager](ctx), opts: opts, pools: map[string]*lane{}}
	for proto, mode := range map[string]S.Mode{"tcp": opts.TCP, "udp": opts.UDP} {
		pool, e := S.New(S.Policy{Mode: mode, Weights: opts.Quality, Cooldown: time.Duration(opts.Cooldown) * time.Second})
		if e != nil {
			return nil, e
		}
		g.pools[proto] = &lane{mode: mode, pool: pool, live: make(map[*flow]string)}
	}
	for i, k := range opts.Tags {
		if !(k == "exit" || strings.HasPrefix(k, "exit-")) || slices.Contains(opts.Tags[:i], k) || opts.Weights[i] < 1 || opts.Weights[i] > 10000 {
			return nil, S.ErrInvalid
		}
	}
	return g, nil
}

func (g *group) Start() error {
	for i, k := range g.opts.Tags {
		dest, ok := g.manager.Outbound(k)
		if !ok {
			return S.ErrInvalid
		}
		for proto, p := range g.pools {
			if slices.Contains(dest.Network(), proto) {
				p.paths = append(p.paths, &path{out: dest, sample: S.Sample{ID: k, Weight: g.opts.Weights[i], Priority: i}})
			}
		}
	}
	// Only the service account and the local admin can access the runtime directory.
	if d := os.Getenv("RUNTIME_DIRECTORY"); d != "" {
		file := filepath.Join(d, "pool.sock")
		if st, e := os.Lstat(file); e == nil && st.Mode()&os.ModeSocket != 0 {
			os.Remove(file)
		}
		l, e := net.Listen("unix", file)
		if e != nil {
			return e
		}
		g.listener = l
		go g.report(l)
	}
	return nil
}
func (g *group) Close() error {
	if g.listener != nil {
		return g.listener.Close()
	}
	return nil
}
func (g *group) report(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		data := map[string][]map[string]any{}
		active := map[string]string{}
		for proto, p := range g.pools {
			p.Lock()
			for _, x := range p.paths {
				row := map[string]any{"tag": x.sample.ID, "active": x.active, "flows": x.count, "errors": x.failures, "blocked": time.Now().Before(x.until)}
				row["up"] = x.sentBytes.Load()
				row["down"] = x.receivedBytes.Load()
				row["samples"] = x.observed
				if proto == "udp" {
					row["datagrams_out"] = x.packetsOut.Load()
					row["datagrams_in"] = x.packetsIn.Load()
				}
				if x.observed > 1 {
					row["jitter_ms"] = math.Round(x.sample.Jitter*10) / 10
				}
				if x.observed > 0 {
					row["latency_ms"] = math.Round(x.sample.Latency*10) / 10
					row["first_ms"] = math.Round(x.sample.Response*10) / 10
				}
				data[proto] = append(data[proto], row)
			}
			for f, k := range p.live {
				if old, ok := active[k]; ok && old != f.x.sample.ID {
					active[k] = ""
				} else if ok || len(active) < 4096 {
					active[k] = f.x.sample.ID
				}
			}
			p.Unlock()
		}
		c.SetWriteDeadline(time.Now().Add(time.Second))
		enc := json.NewEncoder(c)
		enc.Encode(data)
		enc.Encode(active)
		c.Close()
	}
}

func target(a M.Socksaddr) netip.AddrPort {
	if a.IsIP() {
		return a.AddrPort()
	}
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSuffix(a.Fqdn, "."))))
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(h[:16])), a.Port)
}

// No generated traffic. Learn from the user's actual flows on this line.
func (g *group) reserve(ctx context.Context, network string, dest M.Socksaddr) (*flow, error) {
	md := adapter.ContextFrom(ctx)
	p := g.pools[network]
	if p == nil || md == nil || !md.Source.IsIP() || !dest.IsValid() {
		return nil, S.ErrInvalid
	}
	key := S.Flow{Network: network, Source: md.Source.AddrPort(), Destination: target(dest)}
	p.Lock()
	defer p.Unlock()
	if len(p.live) >= 65536 {
		return nil, S.ErrOffline
	}
	now := time.Now()
	if err := p.refresh("", now); err != nil {
		return nil, err
	}
	candidate := p.sampleCandidate(now)
	var warm string
	if candidate != nil {
		warm = candidate.sample.ID
	}
	name, release, err := p.pool.Reserve(key, warm)
	if err != nil {
		return nil, err
	}
	for i, x := range p.paths {
		if name == x.sample.ID {
			if x == candidate {
				p.recordAttempt(i, now)
			}
			x.active++
			x.count++
			f := &flow{udp: network == "udp", l: p, x: x, release: release, start: now, timeout: time.Duration(g.opts.ResponseTimeout) * time.Second}
			digest := sha256.Sum256([]byte(network + "|" + md.Source.Addr.Unmap().String() + "|" + fmt.Sprint(md.Source.Port) + "|" + fmt.Sprint(md.Destination.Port)))
			p.live[f] = hex.EncodeToString(digest[:16])
			return f, nil
		}
	}
	release()
	return nil, S.ErrOffline
}

const (
	sampleTTL      = 2 * time.Minute
	sampleInterval = 10 * time.Second
)

// Caller holds the lane lock. Only new user flows can refresh idle paths.
func (p *lane) sampleCandidate(now time.Time) *path {
	if !p.mode.UsesLatency() || now.Before(p.nextSample) {
		return nil
	}
	for i := range p.paths {
		x := p.paths[(p.cursor+i)%len(p.paths)]
		if x.active != 0 || now.Before(x.until) || now.Sub(x.attemptedAt) < sampleInterval {
			continue
		}
		if x.observed == 0 || x.misses >= 2 || now.Sub(x.measuredAt) >= sampleTTL {
			return x
		}
	}
	return nil
}

func (p *lane) recordAttempt(i int, now time.Time) {
	x := p.paths[i]
	// Allow one initial warmup per path without delaying the other paths.
	if x.observed != 0 || !x.attemptedAt.IsZero() || x.misses != 0 {
		p.nextSample = now.Add(sampleInterval)
	}
	x.attemptedAt = now
	p.cursor = (i + 1) % len(p.paths)
}

func (p *lane) refresh(measured string, now time.Time) error {
	s := make([]S.Sample, 0, len(p.paths))
	for _, x := range p.paths {
		sample := x.sample
		sample.Healthy = !now.Before(x.until)
		sample.Load = float64(x.active) / float64(x.active+x.sample.Weight)
		s = append(s, sample)
	}
	return p.pool.Refresh(s, measured)
}

type flow struct {
	udp             bool
	timeout         time.Duration
	timer           *time.Timer
	unanswered      bool
	closed          bool
	l               *lane
	x               *path
	start           time.Time
	release         func()
	first, finished sync.Once
	sent            atomic.Int64
	received        atomic.Int64
}

// Mark a silent flow once. Never replay application payloads or reroute live sessions.
func (f *flow) wrote(n int, packet bool) {
	if n <= 0 {
		return
	}
	f.x.sentBytes.Add(uint64(n))
	if packet {
		f.x.packetsOut.Add(1)
	}
	// A connected UDP socket also uses the stream wrapper.
	if f.udp || f.timeout == 0 || f.received.Load() > 0 {
		return
	}
	f.l.Lock()
	defer f.l.Unlock()
	if f.closed || f.timer != nil || f.received.Load() > 0 {
		return
	}
	f.timer = time.AfterFunc(f.timeout, func() {
		f.l.Lock()
		defer f.l.Unlock()
		if !f.closed && f.received.Load() == 0 {
			f.miss()
		}
	})
}

// Caller holds lane lock.
func (f *flow) miss() {
	if f.unanswered {
		return
	}
	f.unanswered = true
	x := f.x
	x.failures++
	x.misses++
	x.sample.LossPercent = math.Min(99, .8*x.sample.LossPercent+20)
	if x.misses >= 2 {
		x.until = time.Now().Add(20 * time.Second)
	}
}
func (f *flow) read(n int) {
	if n <= 0 {
		return
	}
	f.received.Add(int64(n))
	f.x.receivedBytes.Add(uint64(n))
	f.first.Do(func() {
		elapsed := float64(time.Since(f.start)) / float64(time.Millisecond)
		f.l.Lock()
		defer f.l.Unlock()
		if f.timer != nil {
			f.timer.Stop()
		}
		if f.closed {
			return
		}
		x := f.x
		s := &x.sample
		if x.observed > 0 {
			s.Jitter = .8*s.Jitter + .2*math.Abs(elapsed-s.Response)
		}
		x.observed++
		x.measuredAt = time.Now()
		s.Response = elapsed
		// Delay after the first request byte is a passive indication of responsiveness.
		// Response also includes connection establishment.
		s.Latency = elapsed
		if offset := f.sent.Load(); offset > 0 {
			s.Latency = math.Max(0, elapsed-float64(offset)/1e6)
		}
		x.misses = 0
		x.until = time.Time{}
		s.LossPercent *= .8
		f.l.refresh(s.ID, x.measuredAt)
	})
}
func (f *flow) finish(failed bool) {
	f.finished.Do(func() {
		f.l.Lock()
		defer f.l.Unlock()
		f.closed = true
		if f.timer != nil {
			f.timer.Stop()
		}
		delete(f.l.live, f)
		f.release()
		x := f.x
		x.active--
		n := f.received.Load()
		if n > 0 {
			rate := float64(n) * 8 / math.Max(time.Since(f.start).Seconds(), .001) / 1e6
			x.sample.Mbps = .8*x.sample.Mbps + .2*rate
		} else if failed || (!f.udp && f.sent.Load() > 0) {
			f.miss()
		} else if !f.udp && x.observed == 0 && x.attemptedAt == f.start {
			// A TCP readiness connection closed before sending any payload.
			// Keep the initial warmup available for the first real request.
			x.attemptedAt = time.Time{}
		}
	})
}

func (g *group) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	f, e := g.reserve(ctx, network, dest)
	if e != nil {
		return nil, e
	}
	c, e := f.x.out.DialContext(ctx, network, dest)
	if e != nil {
		f.finish(true)
		return nil, e
	}
	return &stream{c, f}, nil
}
func (g *group) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	f, e := g.reserve(ctx, "udp", dest)
	if e != nil {
		return nil, e
	}
	c, e := f.x.out.ListenPacket(ctx, dest)
	if e != nil {
		f.finish(true)
		return nil, e
	}
	return &packets{c, f}, nil
}

type stream struct {
	net.Conn
	f *flow
}

func (c *stream) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	if n > 0 && c.f.udp {
		c.f.x.packetsIn.Add(1)
	}
	c.f.read(n)
	return n, e
}
func (c *stream) Write(b []byte) (int, error) {
	if len(b) > 0 {
		c.f.sent.CompareAndSwap(0, time.Since(c.f.start).Nanoseconds()+1)
	}
	n, e := c.Conn.Write(b)
	c.f.wrote(n, c.f.udp)
	return n, e
}
func (c *stream) Close() error { c.f.finish(false); return c.Conn.Close() }
func (c *stream) NeedHandshake() bool {
	ec, ok := c.Conn.(N.EarlyConn)
	return ok && ec.NeedHandshake()
}

type packets struct {
	net.PacketConn
	f *flow
}

func (c *packets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, e := c.PacketConn.ReadFrom(b)
	if n > 0 {
		c.f.x.packetsIn.Add(1)
	}
	c.f.read(n)
	return n, a, e
}
func (c *packets) WriteTo(b []byte, a net.Addr) (int, error) {
	c.f.sent.CompareAndSwap(0, time.Since(c.f.start).Nanoseconds()+1)
	n, e := c.PacketConn.WriteTo(b, a)
	c.f.wrote(n, true)
	return n, e
}
func (c *packets) Close() error { c.f.finish(false); return c.PacketConn.Close() }
