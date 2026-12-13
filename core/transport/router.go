// Package transport binds each new five-tuple to an explicit path dialer.
package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zhongyizhu11-jpg/Bnk/core/scheduler"
)

type Dial func(context.Context, scheduler.Flow) (net.Conn, error)
type Path struct {
	scheduler.Sample
	Dial Dial
}
type Router struct {
	mu      sync.Mutex
	network string
	pool    *scheduler.Pool
	paths   map[string]Dial
	live    map[scheduler.Flow]bool
}

var ErrBusy = errors.New("flow already active")

func New(network string, policy scheduler.Policy) (*Router, error) {
	if network != "tcp" && network != "udp" {
		return nil, scheduler.ErrInvalid
	}
	pool, err := scheduler.New(policy)
	if err != nil {
		return nil, err
	}
	return &Router{network: network, pool: pool, live: map[scheduler.Flow]bool{}}, nil
}

// Replace commits measurements and dialers together. Already open sockets drain.
func (r *Router) Replace(paths []Path) error {
	samples := make([]scheduler.Sample, 0, len(paths))
	d := make(map[string]Dial, len(paths))
	for _, p := range paths {
		if p.Dial == nil {
			return scheduler.ErrInvalid
		}
		samples = append(samples, p.Sample)
		d[p.ID] = p.Dial
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.pool.Replace(samples); err != nil {
		return err
	}
	r.paths = d
	return nil
}

type Session struct {
	conn           net.Conn
	id             string
	once           sync.Once
	release        func()
	sent, received atomic.Uint64
	err            error
}

func (s *Session) Path() string            { return s.id }
func (s *Session) Bytes() (uint64, uint64) { return s.sent.Load(), s.received.Load() }
func (s *Session) Read(b []byte) (int, error) {
	n, e := s.conn.Read(b)
	s.received.Add(uint64(n))
	return n, e
}
func (s *Session) Write(b []byte) (int, error) {
	n, e := s.conn.Write(b)
	s.sent.Add(uint64(n))
	return n, e
}
func (s *Session) Close() error {
	s.once.Do(func() { defer s.release(); s.err = s.conn.Close() })
	return s.err
}
func (r *Router) Open(ctx context.Context, f scheduler.Flow) (*Session, error) {
	if f.Network != r.network {
		return nil, scheduler.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.live[f] {
		r.mu.Unlock()
		return nil, ErrBusy
	}
	id, err := r.pool.Acquire(f)
	if err != nil {
		r.mu.Unlock()
		return nil, err
	}
	dial := r.paths[id]
	r.live[f] = true
	r.mu.Unlock()
	release := func() { r.mu.Lock(); defer r.mu.Unlock(); delete(r.live, f); r.pool.Release(f) }
	conn, err := dial(ctx, f)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil || conn == nil {
		if conn != nil {
			conn.Close()
		}
		release()
		if err == nil {
			err = scheduler.ErrInvalid
		}
		return nil, err
	}
	return &Session{conn: conn, id: id, release: release}, nil
}
func (s *Session) LocalAddr() net.Addr                { return s.conn.LocalAddr() }
func (s *Session) RemoteAddr() net.Addr               { return s.conn.RemoteAddr() }
func (s *Session) SetDeadline(t time.Time) error      { return s.conn.SetDeadline(t) }
func (s *Session) SetReadDeadline(t time.Time) error  { return s.conn.SetReadDeadline(t) }
func (s *Session) SetWriteDeadline(t time.Time) error { return s.conn.SetWriteDeadline(t) }

var _ net.Conn = (*Session)(nil)
