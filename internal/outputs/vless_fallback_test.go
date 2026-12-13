// Tests for vless address failover (server → fallback_servers, sticky).
package outputs

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
)

func newTestVless(t *testing.T, server string, fallbacks []string) *vlessOutput {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	log := root.Named("out.t")
	cfg := config.OutputConfig{
		Name: "t", Type: "vless", Server: server, FallbackServers: fallbacks,
		UUID: "00000000-0000-0000-0000-000000000001", ServerName: "x",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ShortID: "ab",
	}
	v, err := newVless(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// dialRecorder — a dialServer replacement: dead addresses return an error,
// live ones a net.Pipe; the call order is written to a slice.
type dialRecorder struct {
	mu    sync.Mutex
	calls []string
	dead  map[string]bool
	dials atomic.Uint64
}

func (r *dialRecorder) fn(ctx context.Context, server, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.calls = append(r.calls, server)
	r.mu.Unlock()
	if r.dead[server] {
		return nil, fmt.Errorf("dial %s: timed out", server)
	}
	r.dials.Add(1)
	c1, c2 := net.Pipe()
	go func() {
		buf := make([]byte, 16)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()
	return c1, nil
}

func TestFallbackDeadPrimary(t *testing.T) { // 3.1
	v := newTestVless(t, "10.255.255.1:1", []string{"10.255.255.2:2"})
	rec := &dialRecorder{dead: map[string]bool{"10.255.255.1:1": true}}
	v.dialFn = rec.fn

	conn, err := v.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dial должен пройти через fallback: %v", err)
	}
	conn.Close()
	if v.Dials() != 1 || v.Failed() != 0 {
		t.Fatalf("счётчики: dials=%d failed=%d (ожидалось 1/0)", v.Dials(), v.Failed())
	}
	if g, _ := v.lastGood.Load().(string); g != "10.255.255.2:2" {
		t.Fatalf("sticky: %q (ожидался fallback-адрес)", g)
	}
}

func TestStickyPreferredThenReset(t *testing.T) { // 3.2
	v := newTestVless(t, "10.255.255.1:1", []string{"10.255.255.2:2"})
	rec := &dialRecorder{dead: map[string]bool{"10.255.255.2:2": true}} // the sticky address died
	v.dialFn = rec.fn
	v.lastGood.Store("10.255.255.2:2")

	conn, err := v.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dial после сброса sticky: %v", err)
	}
	conn.Close()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.calls) < 2 || rec.calls[0] != "10.255.255.2:2" || rec.calls[1] != "10.255.255.1:1" {
		t.Fatalf("порядок: %v (ожидался sticky → server)", rec.calls)
	}
	if g, _ := v.lastGood.Load().(string); g != "10.255.255.1:1" {
		t.Fatalf("sticky не вернулся к server: %q", g)
	}
}

func TestNoFallbacksUnchanged(t *testing.T) { // 3.3
	v := newTestVless(t, "10.255.255.1:1", nil)
	rec := &dialRecorder{dead: map[string]bool{"10.255.255.1:1": true}}
	v.dialFn = rec.fn

	if _, err := v.DialContext(context.Background(), "tcp", "example.com:443"); err == nil {
		t.Fatal("ожидалась ошибка (все адреса мертвы)")
	}
	if v.Failed() != 1 || v.Dials() != 0 {
		t.Fatalf("счётчики: dials=%d failed=%d (ожидалось 0/1)", v.Dials(), v.Failed())
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.calls) != 1 {
		t.Fatalf("попыток: %d (ожидалась одна)", len(rec.calls))
	}
}

func TestStickySkipsPrimary(t *testing.T) { // 2.2: a live sticky does not pay the timeout
	v := newTestVless(t, "10.255.255.1:1", []string{"10.255.255.2:2"})
	rec := &dialRecorder{dead: map[string]bool{}} // everything alive
	v.dialFn = rec.fn
	v.lastGood.Store("10.255.255.2:2")

	conn, err := v.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.calls) != 1 || rec.calls[0] != "10.255.255.2:2" {
		t.Fatalf("первым должен идти sticky: %v", rec.calls)
	}
}

func TestProbePrimaryAlive(t *testing.T) { // 2.1
	v := newTestVless(t, "10.255.255.1:1", []string{"10.255.255.2:2"})
	rec := &dialRecorder{dead: map[string]bool{}} // the primary came back alive
	v.dialFn = rec.fn
	v.lastGood.Store("10.255.255.2:2")

	v.probePrimary()
	if g, _ := v.lastGood.Load().(string); g != "10.255.255.1:1" {
		t.Fatalf("проба не вернула первичный: %q", g)
	}
}

func TestProbePrimaryDead(t *testing.T) { // 2.2
	v := newTestVless(t, "10.255.255.1:1", []string{"10.255.255.2:2"})
	rec := &dialRecorder{dead: map[string]bool{"10.255.255.1:1": true}}
	v.dialFn = rec.fn
	v.lastGood.Store("10.255.255.2:2")

	v.probePrimary()
	if g, _ := v.lastGood.Load().(string); g != "10.255.255.2:2" {
		t.Fatalf("проба мёртвого первичного не должна менять sticky: %q", g)
	}
}

func TestParallelInstancesIsolation(t *testing.T) { // 3.4
	v1 := newTestVless(t, "10.255.255.1:1", nil)
	v2 := newTestVless(t, "10.255.255.2:2", nil)
	r1 := &dialRecorder{dead: map[string]bool{}} // both alive — an isolation test
	r2 := &dialRecorder{dead: map[string]bool{}}
	v1.dialFn = r1.fn
	v2.dialFn = r2.fn

	c1, err1 := v1.DialContext(context.Background(), "tcp", "x:443")
	if err1 != nil {
		t.Fatalf("v1: %v", err1)
	}
	defer c1.Close()
	c2, err2 := v2.DialContext(context.Background(), "tcp", "x:443")
	if err2 != nil {
		t.Fatalf("v2: %v", err2)
	}
	defer c2.Close()

	// isolated counters/sticky
	if v1.Dials() != 1 || v2.Dials() != 1 {
		t.Fatalf("dials: %d/%d (ожидается 1/1)", v1.Dials(), v2.Dials())
	}
	if g, _ := v1.lastGood.Load().(string); g != "10.255.255.1:1" {
		t.Fatalf("v1 sticky: %q", g)
	}
	if g, _ := v2.lastGood.Load().(string); g != "10.255.255.2:2" {
		t.Fatalf("v2 sticky: %q", g)
	}
}
