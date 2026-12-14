// Tests for the hopper with prioritized front levels: the top level is the
// working carrier (rotated by the schedule), the lower ones are degradation
// fallbacks; cascading down / returning to the top; disabled fronts.
package outputs

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
)

func frontP(server, name string, prio int) config.FrontConfig {
	return config.FrontConfig{
		OutputConfig: config.OutputConfig{
			Name: name, Type: "vless", Server: server,
			UUID: "00000000-0000-0000-0000-000000000001", ServerName: "x",
			PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ShortID: "ab",
		},
		Priority: prio,
	}
}

func newTestHopper(t *testing.T, secret string, slot time.Duration, fronts ...config.FrontConfig) *hopperOutput {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range fronts {
		if fronts[i].Name == "" {
			fronts[i].Name = fmt.Sprintf("front%d", i)
		}
	}
	h, err := newHopper(config.OutputConfig{
		Name: "hop", Type: "hopper",
		Hop: config.HopConfig{Secret: secret, Slot: slot, Fronts: fronts},
	}, root.Named("out.hop"))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func setDial(h *hopperOutput, i int, calls *atomic.Uint64, fail *atomic.Bool) {
	v := h.fronts[i].out.(*vlessOutput)
	v.dialFn = func(ctx context.Context, server, addr string) (net.Conn, error) {
		calls.Add(1)
		if fail.Load() {
			return nil, fmt.Errorf("dial %s: timed out", server)
		}
		c, _ := net.Pipe()
		return c, nil
	}
}

// Task 3.1: both fronts alive → always the top level, the lower one untouched.
func TestTopLevelPreferred(t *testing.T) {
	var c0, c1 atomic.Uint64
	var f0, f1 atomic.Bool
	h := newTestHopper(t, "s", 10*time.Second,
		frontP("192.0.2.10:443", "fast", 0),
		frontP("192.0.2.11:443", "steady", 1))
	setDial(h, 0, &c0, &f0)
	setDial(h, 1, &c1, &f1)

	now := time.Unix(1_700_000_000, 0)
	h.nowFn = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		conn, err := h.DialContext(context.Background(), "tcp", "example.com:80")
		if err != nil {
			t.Fatalf("dial #%d: %v", i, err)
		}
		conn.Close()
		now = now.Add(11 * time.Second) // next slot
	}
	if c1.Load() != 0 {
		t.Errorf("the lower level was chosen %d times while the top one was alive", c1.Load())
	}
	if c0.Load() == 0 {
		t.Fatal("the top level was not used")
	}
}

// Task 3.2: a dark top level → degrade to the lower one; after the probe — return.
func TestDegradeAndRecover(t *testing.T) {
	var f0, f1 atomic.Bool
	h := newTestHopper(t, "s", 10*time.Second,
		frontP("192.0.2.10:443", "fast", 0),
		frontP("192.0.2.11:443", "steady", 1))
	base := time.Unix(1_700_000_000, 0)
	now := base
	h.nowFn = func() time.Time { return now }
	setDial(h, 0, &atomic.Uint64{}, &f0)
	setDial(h, 1, &atomic.Uint64{}, &f1)

	// dark phase: the top level dies
	f0.Store(true)
	if _, err := h.DialContext(context.Background(), "tcp", "example.com:80"); err != nil {
		t.Fatalf("degradation to the lower level: %v", err)
	}

	// the background probe confirmed the top level is alive
	f0.Store(false)
	h.probeFronts()

	// a new slot → return to the top
	now = base.Add(11 * time.Second)
	conn, err := h.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("return to the top: %v", err)
	}
	conn.Close()
	if h.lastChoice != 0 {
		t.Fatalf("after return, front %d is active, expected 0 (top level)", h.lastChoice)
	}
}

// Task 3.3: a cascade of three levels down and back; disabled is skipped.
func TestCascadeThreeLevels(t *testing.T) {
	h := newTestHopper(t, "s", 10*time.Second,
		frontP("192.0.2.10:443", "l0", 0),
		frontP("192.0.2.11:443", "l1", 1),
		frontP("192.0.2.12:443", "l2", 2))
	base := time.Unix(1_700_000_000, 0)
	now := base
	h.nowFn = func() time.Time { return now }
	var f0, f1, f2 atomic.Bool
	setDial(h, 0, &atomic.Uint64{}, &f0)
	setDial(h, 1, &atomic.Uint64{}, &f1)
	setDial(h, 2, &atomic.Uint64{}, &f2)

	// l0 and l1 die → only l2 is alive
	f0.Store(true)
	f1.Store(true)
	if _, err := h.DialContext(context.Background(), "tcp", "example.com:80"); err != nil {
		t.Fatalf("cascade down to l2: %v", err)
	}
	if h.lastChoice != 2 {
		t.Fatalf("front %d is active, expected 2 (last alive level)", h.lastChoice)
	}

	// l0 comes back alive → return to the top via the probe
	f0.Store(false)
	h.probeFronts()
	now = now.Add(11 * time.Second)
	if _, err := h.DialContext(context.Background(), "tcp", "example.com:80"); err != nil {
		t.Fatalf("return to the top: %v", err)
	}
	if h.lastChoice != 0 {
		t.Fatalf("after return, front %d is active, expected 0", h.lastChoice)
	}

	// a disabled top level → the level is skipped right away; move the time
	// forward so the level-1 error mark (from the cascade) cools down
	h.fronts[0].enabled = false
	now = now.Add(61 * time.Second)
	h.fronts[1].out.(*vlessOutput).dialFn = func(ctx context.Context, server, addr string) (net.Conn, error) {
		c, _ := net.Pipe()
		return c, nil
	}
	if _, err := h.DialContext(context.Background(), "tcp", "example.com:80"); err != nil {
		t.Fatalf("dial after disabled: %v", err)
	}
	if h.lastChoice != 1 {
		t.Fatalf("front %d is active, expected 1 (level 0 is out)", h.lastChoice)
	}
	_ = io.Discard
	_ = strings.TrimSpace
}
