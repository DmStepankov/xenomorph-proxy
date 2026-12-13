// wss-tunnel tests: address round-trip, end-to-end relay client→server→target,
// token rejection, error frame, frame limit, allow_private.
package listeners

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/outputs"
	"proxyhub/internal/router"
)

// stubOutput is a stub target: DialContext returns a pinned conn.
type stubOutput struct {
	name string
	conn net.Conn
	fail bool
}

func (s *stubOutput) Name() string { return s.name }
func (s *stubOutput) Kind() string { return "stub" }
func (s *stubOutput) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	if s.fail {
		return nil, errors.New("цель недостижима (заглушка)")
	}
	a, b := net.Pipe()
	s.conn = a
	go func() { // echo server: everything received is sent back
		buf := make([]byte, 4096)
		for {
			n, err := a.Read(buf)
			if err != nil {
				return
			}
			if _, werr := a.Write(buf[:n]); werr != nil {
				return
			}
		}
	}()
	return b, nil
}
func (s *stubOutput) Healthy() bool     { return true }
func (s *stubOutput) LastError() string { return "" }
func (s *stubOutput) Dials() uint64     { return 0 }
func (s *stubOutput) Failed() uint64    { return 0 }

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestWSTun(t *testing.T, out router.Output, allowPrivate bool) *wstunListener {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	w := NewWSTun(config.ListenerConfig{
		Name: "wstun-t", Type: "wstun", Listen: "127.0.0.1:0",
		Secret: testToken, AllowPrivate: allowPrivate,
	}, router.New(out), root)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = w.Run(ctx)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for w.Addr() == "127.0.0.1:0" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return w.(*wstunListener)
}

func newTestClient(t *testing.T, addr string) router.Output {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := outputs.NewWSS(config.OutputConfig{
		Name: "wss-t", Type: "wss", WSSUrl: "ws://" + addr + "/" + testToken,
	}, root.Named("wss-t"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Tasks 4.1+4.2: address round-trip + end-to-end relay (client → wstun → target).
func TestWSSRoundTrip(t *testing.T) {
	stub := &stubOutput{name: "stub"}
	w := newTestWSTun(t, stub, false)
	c := newTestClient(t, w.Addr())

	conn, err := c.DialContext(context.Background(), "tcp", "149.154.167.51:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello через туннель")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("эхо не совпало: %q", buf)
	}
}

// Task 4.3: a wrong token → 403.
func TestWSSBadToken(t *testing.T) {
	stub := &stubOutput{name: "stub"}
	w := newTestWSTun(t, stub, false)
	root, _ := logx.New("error", "")
	c, err := outputs.NewWSS(config.OutputConfig{
		Name: "wss-t", Type: "wss",
		WSSUrl: "ws://" + w.Addr() + "/0000000000000000000000000000000000000000",
	}, root.Named("wss-t"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialContext(context.Background(), "tcp", "example.com:443"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("ожидался 403, получено: %v", err)
	}
}

// Task 4.3: an unreachable target → the error frame reaches the client (on the first Read).
func TestWSSDialErrorFrame(t *testing.T) {
	stub := &stubOutput{name: "stub", fail: true}
	w := newTestWSTun(t, stub, false)
	c := newTestClient(t, w.Addr())
	conn, err := c.DialContext(context.Background(), "tcp", "203.0.113.1:1") // TEST-NET-3, not private
	if err != nil {
		t.Fatalf("dial (ожидался возврат без ошибки): %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 256)
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(buf); err == nil || !strings.Contains(err.Error(), "недостижима") {
		t.Fatalf("ожидалась кадр-ошибка, получено: %v", err)
	}
}

// Task 4.4: allow_private=false blocks private targets (an error frame on Read).
func TestWSSPrivateBlocked(t *testing.T) {
	stub := &stubOutput{name: "stub"}
	w := newTestWSTun(t, stub, false)
	c := newTestClient(t, w.Addr())
	conn, err := c.DialContext(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 256)
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(buf); err == nil || !strings.Contains(err.Error(), "приватной") {
		t.Fatalf("ожидался запрет приватной цели, получено: %v", err)
	}
}

// Task 4.4: a frame larger than the limit tears the connection down.
func TestWSSFrameLimit(t *testing.T) {
	stub := &stubOutput{name: "stub"}
	w := newTestWSTun(t, stub, true) // allow private so we can reach the frame limit
	c := newTestClient(t, w.Addr())
	conn, err := c.DialContext(context.Background(), "tcp", "127.0.0.1:9999")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	big := make([]byte, 2<<20) // 2MiB > the 1MiB limit
	_, werr := conn.Write(big)
	buf := make([]byte, 128)
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, rerr := conn.Read(buf)
	if werr == nil && rerr == nil {
		t.Fatal("ожидался разрыв после превышения лимита кадра (write или read)")
	}
}
