package transport

import (
	"context"
	"errors"
	"github.com/zhongyizhu11-jpg/Bnk/core/scheduler"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func endpoint(t *testing.T, n, addr, id string) Path {
	t.Helper()
	var dest string
	if n == "tcp" {
		l, e := net.Listen(n, addr)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		dest = l.Addr().String()
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					c.SetDeadline(time.Now().Add(5 * time.Second))
					var b [1]byte
					for {
						if _, e := io.ReadFull(c, b[:]); e != nil {
							return
						}
						if _, e := c.Write([]byte(id)); e != nil {
							return
						}
					}
				}(c)
			}
		}()
	} else {
		l, e := net.ListenPacket(n, addr)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		dest = l.LocalAddr().String()
		go func() {
			var b [1]byte
			for {
				_, a, e := l.ReadFrom(b[:])
				if e != nil {
					return
				}
				l.WriteTo([]byte(id), a)
			}
		}()
	}
	return Path{scheduler.Sample{ID: id, Healthy: true, Weight: 1}, func(ctx context.Context, f scheduler.Flow) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, f.Network, dest)
	}}
}
func TestFlow(t *testing.T) {
	for _, n := range []string{"tcp", "udp"} {
		for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
			t.Run(n+addr, func(t *testing.T) {
				a, b := endpoint(t, n, addr, "a"), endpoint(t, n, addr, "b")
				r, _ := New(n, scheduler.Policy{Mode: scheduler.Priority})
				if e := r.Replace([]Path{a, b}); e != nil {
					t.Fatal(e)
				}
				ctx := context.Background()
				f := scheduler.Flow{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Destination: netip.MustParseAddrPort("192.0.2.2:443"), Network: n}
				check := func(c *Session, want string) {
					t.Helper()
					c.SetDeadline(time.Now().Add(2 * time.Second))
					if _, e := c.Write([]byte{42}); e != nil {
						t.Fatal(e)
					}
					var reply [1]byte
					if _, e := io.ReadFull(c, reply[:]); e != nil || string(reply[:]) != want || c.Path() != want {
						t.Fatal(reply, e)
					}
				}
				c, e := r.Open(ctx, f)
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				check(c, "a")
				if _, e = r.Open(ctx, f); e != ErrBusy {
					t.Fatal(e)
				}
				if e = r.Replace([]Path{b}); e != nil {
					t.Fatal(e)
				}
				check(c, "a")
				if sent, recv := c.Bytes(); sent != 2 || recv != 2 {
					t.Fatal(sent, recv)
				}
				c.Close()
				if r.Replace([]Path{a, a}) == nil {
					t.Fatal("duplicate")
				}
				d, e := r.Open(ctx, f)
				if e != nil {
					t.Fatal(e)
				}
				defer d.Close()
				check(d, "b")
				d.Close()
				b.Healthy = false
				r.Replace([]Path{b})
				if _, e = r.Open(ctx, f); e != scheduler.ErrOffline {
					t.Fatal(e)
				}
				fail := errors.New("failed path")
				a.Dial = func(context.Context, scheduler.Flow) (net.Conn, error) { return nil, fail }
				r.Replace([]Path{a})
				for i := 0; i < 2; i++ {
					if _, e = r.Open(ctx, f); e != fail {
						t.Fatal(e)
					}
				}
			})
		}
	}
}
