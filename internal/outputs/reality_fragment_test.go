// Tests for ClientHello fragmentation: defaults from an empty fragment section,
// custom size/delay, segmentation and pauses checked on the write wrapper.
package outputs

import (
	"io"
	"net"
	"testing"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
)

func newTestVlessWithFragment(t *testing.T, frag config.FragmentConfig) *vlessOutput {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	log := root.Named("out.t")
	cfg := config.OutputConfig{
		Name: "t", Type: "vless", Server: "192.0.2.1:443",
		UUID: "00000000-0000-0000-0000-000000000001", ServerName: "x",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ShortID: "ab",
		Fragment: frag,
	}
	v, err := newVless(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Task 3.1: the fragment section is unset — defaults 256B/15ms (the earlier behavior).
func TestFragmentDefaults(t *testing.T) {
	v := newTestVlessWithFragment(t, config.FragmentConfig{})
	if v.rc.FragmentSize != defaultFragmentSize {
		t.Errorf("FragmentSize = %d, want default %d", v.rc.FragmentSize, defaultFragmentSize)
	}
	if v.rc.FragmentDelay != defaultFragmentDelay {
		t.Errorf("FragmentDelay = %v, want default %v", v.rc.FragmentDelay, defaultFragmentDelay)
	}
	// Explicit zero/negative also yields the default (normalization).
	v0 := newTestVlessWithFragment(t, config.FragmentConfig{Size: 0, Delay: -1 * time.Second})
	if v0.rc.FragmentSize != defaultFragmentSize || v0.rc.FragmentDelay != defaultFragmentDelay {
		t.Errorf("zero normalization: size=%d delay=%v, want %d/%v",
			v0.rc.FragmentSize, v0.rc.FragmentDelay, defaultFragmentSize, defaultFragmentDelay)
	}
}

// Task 3.2: custom size/delay make it through to realityConfig.
func TestFragmentCustom(t *testing.T) {
	v := newTestVlessWithFragment(t, config.FragmentConfig{Size: 100, Delay: time.Millisecond})
	if v.rc.FragmentSize != 100 || v.rc.FragmentDelay != time.Millisecond {
		t.Errorf("custom parameters lost: size=%d delay=%v", v.rc.FragmentSize, v.rc.FragmentDelay)
	}
}

// countingConn — a net.Pipe wrapper that counts writes.
type countingConn struct {
	net.Conn
	writes int
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes++
	return c.Conn.Write(p)
}

// Task 3.2: the CH is fragmented per the custom size/delay — the number of segments
// and pauses is checked on the write wrapper (only the first record is fragmented).
func TestFragmentFirstWriteSegments(t *testing.T) {
	pipeR, pipeW := net.Pipe()
	go io.Copy(io.Discard, pipeR) // drain so Write does not block
	defer pipeW.Close()

	under := &countingConn{Conn: pipeW}
	fw := &fragmentFirstWrite{Conn: under, size: 100, delay: 10 * time.Millisecond}

	payload := make([]byte, 350) // 4 chunks: 100+100+100+50 → 3 pauses
	start := time.Now()
	if n, err := fw.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(payload))
	}
	elapsed := time.Since(start)

	if under.writes != 4 {
		t.Errorf("under-writes = %d, want 4 (350B in chunks of 100)", under.writes)
	}
	if min := 3 * 10 * time.Millisecond; elapsed < min {
		t.Errorf("elapsed = %v, want ≥ %v (3 pauses of 10ms)", elapsed, min)
	}

	// Subsequent writes must NOT be fragmented (splitDone).
	before := under.writes
	if _, err := fw.Write(make([]byte, 500)); err != nil {
		t.Fatal(err)
	}
	if under.writes != before+1 {
		t.Errorf("second recording must not be fragmented: +%d writes", under.writes-before)
	}
}

// Task 3.1: default behavior — 256B chunks and 15ms pauses (as before).
func TestFragmentFirstWriteDefaultBehavior(t *testing.T) {
	pipeR, pipeW := net.Pipe()
	go io.Copy(io.Discard, pipeR)
	defer pipeW.Close()

	under := &countingConn{Conn: pipeW}
	fw := &fragmentFirstWrite{Conn: under, size: defaultFragmentSize, delay: defaultFragmentDelay}

	payload := make([]byte, 600) // 3 chunks: 256+256+88 → 2 pauses
	start := time.Now()
	if n, err := fw.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(payload))
	}

	if under.writes != 3 {
		t.Errorf("under-writes = %d, want 3 (600B in chunks of 256)", under.writes)
	}
	if min := 2 * defaultFragmentDelay; time.Since(start) < min {
		t.Errorf("pauses not respected: elapsed < %v", min)
	}
}
