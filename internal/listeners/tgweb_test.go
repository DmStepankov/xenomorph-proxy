package listeners

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
)

const testHost = "proxy.example.com"

// Vector from PROTOCOL.md.
func TestBridgeCapabilityVector(t *testing.T) {
	secret, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if got, want := bridgeCapability(secret, testHost), "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"; got != want {
		t.Fatalf("capability = %s, want %s", got, want)
	}
}

func TestParseFramesRoundTrip(t *testing.T) {
	var batch []byte
	batch = append(batch, encodeFrame(frameOPEN, 7, nil)...)
	batch = append(batch, encodeFrame(frameDATA, 7, []byte("hi"))...)
	fs, err := parseFrames(batch)
	if err != nil || len(fs) != 2 || fs[0].typ != frameOPEN || fs[0].id != 7 || string(fs[1].payload) != "hi" {
		t.Fatalf("frames = %+v, err = %v", fs, err)
	}
	for name, bad := range map[string][]byte{
		"пусто":           {},
		"обрезан header":  {1, 0, 0},
		"обрезан payload": {2, 0, 0, 1, 0, 0, 0, 5, 'x'},
		"огромный":        {2, 0, 0, 1, 0xff, 0xff, 0xff, 0xff},
	} {
		if _, err := parseFrames(bad); err == nil {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
}

func TestPageNonceFreshPerResponse(t *testing.T) {
	re := regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]{22})'`)
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		p := renderBridgePage(testHost, "BOOT")
		m := re.FindStringSubmatch(p.csp)
		if m == nil {
			t.Fatalf("csp без nonce: %s", p.csp)
		}
		if seen[m[1]] {
			t.Fatalf("nonce повторился: %s", m[1])
		}
		seen[m[1]] = true
		if !strings.Contains(string(p.body), `nonce="`+m[1]+`"`) {
			t.Fatal("nonce в теле не совпал с CSP")
		}
	}
}

// --- integration rig ---

type rig struct {
	l   *tgwebListener
	srv *httptest.Server
}

func newRig(t *testing.T, serve func(net.Conn)) *rig {
	t.Helper()
	root, err := logx.New("error", "")
	if err != nil {
		t.Fatal(err)
	}
	l, err := newTGWeb(config.ListenerConfig{
		Name: "t", Hostname: testHost, WebSecret: "000102030405060708090a0b0c0d0e0f",
	}, root, func() Listener { return nil })
	if err != nil {
		t.Fatal(err)
	}
	l.serve = serve
	srv := httptest.NewServer(http.HandlerFunc(l.serveHTTP))
	t.Cleanup(srv.Close)
	return &rig{l: l, srv: srv}
}

var bootRe = regexp.MustCompile(`const bootstrap="([A-Za-z0-9_-]{22})"`)

func (r *rig) bootstrap(t *testing.T) string {
	t.Helper()
	resp, err := http.Get(r.srv.URL + "/?bridge=" + r.l.capability)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("bridge: %d %v", resp.StatusCode, resp.Header)
	}
	m := bootRe.FindSubmatch(body)
	if m == nil {
		t.Fatalf("bootstrap не найден в странице:\n%s", body)
	}
	return string(m[1])
}

func helloBody() []byte { return encodeFrame(frameHELLO, 0, []byte{1}) }

func (r *rig) session(t *testing.T, bootstrap string, body []byte) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, r.srv.URL+"/api/v1/session", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bootstrap)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp, resp.Header.Get("X-Session-Token")
}

func (r *rig) dial(t *testing.T, sess string) *websocket.Conn {
	t.Helper()
	u := "ws" + strings.TrimPrefix(r.srv.URL, "http") + "/api/v1/ws"
	d := websocket.Dialer{Subprotocols: []string{"tproxy-v1." + sess}}
	c, resp, err := d.Dial(u, nil)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		t.Fatalf("ws dial: %v (http %d)", err, code)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (r *rig) connect(t *testing.T) *websocket.Conn {
	t.Helper()
	_, sess := r.session(t, r.bootstrap(t), helloBody())
	return r.dial(t, sess)
}

func send(t *testing.T, c *websocket.Conn, frames ...[]byte) {
	t.Helper()
	if err := c.WriteMessage(websocket.BinaryMessage, bytes.Join(frames, nil)); err != nil {
		t.Fatal(err)
	}
}

// recv reads one message and parses the frames.
func recv(t *testing.T, c *websocket.Conn) []sharedFrame {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, msg, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	fs, err := parseFrames(msg)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func echoBackend(c net.Conn) {
	defer c.Close()
	_, _ = io.Copy(c, c)
}

func windowDelta(f sharedFrame) uint32 { return binary.BigEndian.Uint32(f.payload) }

func TestSessionFlow(t *testing.T) {
	r := newRig(t, echoBackend)

	// without/with a wrong capability — the public site, not the bridge
	resp, err := http.Get(r.srv.URL + "/?bridge=wrong")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "It works") {
		t.Errorf("неверный capability не уводит на публичную страницу: %s", body)
	}

	boot := r.bootstrap(t)

	// bad HELLOs must not consume it... but the bootstrap is one-time only for a valid exchange
	for name, b := range map[string][]byte{
		"не HELLO":     encodeFrame(frameOPEN, 1, nil),
		"ненулевой id": encodeFrame(frameHELLO, 5, []byte{1}),
		"версия не 1":  encodeFrame(frameHELLO, 0, []byte{2}),
		"два кадра":    append(helloBody(), helloBody()...),
		"пусто":        nil,
		"длиннее 64":   append(helloBody(), make([]byte, 100)...),
	} {
		if resp, _ := r.session(t, boot, b); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: код %d, ожидался 404", name, resp.StatusCode)
		}
	}
	resp2, sess := r.session(t, boot, helloBody())
	if resp2.StatusCode != 200 || sess == "" || resp2.Header.Get("X-Carrier-Mode") != "websocket" {
		t.Fatalf("session: %d %v", resp2.StatusCode, resp2.Header)
	}
	// the bootstrap is one-time
	if resp, _ := r.session(t, boot, helloBody()); resp.StatusCode != http.StatusNotFound {
		t.Errorf("повторный bootstrap: код %d, ожидался 404", resp.StatusCode)
	}

	ws := r.dial(t, sess)
	// a second carrier for the same session is forbidden (and the first one has already "eaten" it — the token is alive)
	u := "ws" + strings.TrimPrefix(r.srv.URL, "http") + "/api/v1/ws"
	d := websocket.Dialer{Subprotocols: []string{"tproxy-v1." + sess}}
	if _, resp, err := d.Dial(u, nil); err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("второй носитель принят: err=%v", err)
	}

	send(t, ws, encodeFrame(frameOPEN, 1, nil), encodeFrame(frameDATA, 1, []byte("ping")))
	var gotData, gotWindow bool
	for !(gotData && gotWindow) {
		for _, f := range recv(t, ws) {
			switch {
			case f.typ == frameDATA && f.id == 1 && string(f.payload) == "ping":
				gotData = true
			case f.typ == frameWINDOW && f.id == 1 && windowDelta(f) == 4:
				gotWindow = true // credit is returned ONLY after writing to the backend
			}
		}
	}
}

func TestSessionRemovedWhenCarrierDies(t *testing.T) {
	r := newRig(t, echoBackend)
	_, sess := r.session(t, r.bootstrap(t), helloBody())
	ws := r.dial(t, sess)
	ws.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.l.sessMu.Lock()
		n := len(r.l.sessions)
		r.l.sessMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("сессия не удалена после смерти носителя")
}

func TestStreamIDReuseAndDuplicateOpen(t *testing.T) {
	r := newRig(t, echoBackend)
	ws := r.connect(t)

	send(t, ws, encodeFrame(frameOPEN, 3, nil), encodeFrame(frameOPEN, 3, nil))
	if fs := recv(t, ws); fs[0].typ != frameCLOSE || fs[0].id != 3 {
		t.Fatalf("дубликат OPEN: ожидался CLOSE 3, получено %+v", fs)
	}
	send(t, ws, encodeFrame(frameCLOSE, 3, nil))
	time.Sleep(50 * time.Millisecond)
	send(t, ws, encodeFrame(frameOPEN, 3, nil)) // an id must not be reused
	if fs := recv(t, ws); fs[0].typ != frameCLOSE || fs[0].id != 3 {
		t.Fatalf("повторный id: ожидался CLOSE 3, получено %+v", fs)
	}
	// late DATA/WINDOW/CLOSE on a closed stream — ignored, the carrier stays alive
	send(t, ws, encodeFrame(frameDATA, 3, []byte("late")), encodeFrame(frameCLOSE, 3, nil))
	send(t, ws, encodeFrame(frameOPEN, 4, nil), encodeFrame(frameDATA, 4, []byte("x")))
	for {
		fs := recv(t, ws)
		if fs[0].typ == frameDATA && fs[0].id == 4 {
			return
		}
	}
}

func TestProtocolViolationClosesCarrier(t *testing.T) {
	cases := map[string][]byte{
		"OPEN stream 0":   encodeFrame(frameOPEN, 0, nil),
		"WINDOW нулевой":  encodeFrame(frameWINDOW, 1, []byte{0, 0, 0, 0}),
		"WINDOW не 4 б.":  encodeFrame(frameWINDOW, 1, []byte{1}),
		"HELLO повторно":  helloBody(),
		"неизвестный тип": encodeFrame(0x77, 1, nil),
	}
	for name, frame := range cases {
		r := newRig(t, echoBackend)
		ws := r.connect(t)
		send(t, ws, frame)
		_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := ws.ReadMessage(); err == nil {
			t.Errorf("%s: носитель не закрыт", name)
		}
	}
}

func TestTextMessageClosesCarrier(t *testing.T) {
	r := newRig(t, echoBackend)
	ws := r.connect(t)
	_ = ws.WriteMessage(websocket.TextMessage, []byte("nope"))
	_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := ws.ReadMessage(); err == nil {
		t.Fatal("текстовое сообщение должно закрывать носитель")
	}
}

// The client sent more than the window — the stream aborts, the carrier survives.
func TestClientCreditViolationAbortsStream(t *testing.T) {
	block := make(chan struct{})
	r := newRig(t, func(c net.Conn) { <-block; c.Close() }) // the backend does not read
	t.Cleanup(func() { close(block) })
	ws := r.connect(t)

	chunk := make([]byte, 512<<10)
	frames := [][]byte{encodeFrame(frameOPEN, 1, nil)}
	for i := 0; i < 9; i++ { // 9×512 KiB = 4.5 MiB > 4 MiB
		frames = append(frames, encodeFrame(frameDATA, 1, chunk))
	}
	for _, f := range frames {
		send(t, ws, f)
	}
	for {
		fs := recv(t, ws)
		if fs[0].typ == frameCLOSE && fs[0].id == 1 {
			break
		}
	}
	// the carrier is alive: a neighboring stream works
	send(t, ws, encodeFrame(frameOPEN, 2, nil))
	_ = ws.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, _, err := ws.ReadMessage(); err != nil {
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("носитель закрыт после нарушения одного потока: %v", err)
		}
	}
}

// Relay → client: without a WINDOW from the client the server sends at most 4 MiB.
func TestServerRespectsClientCredit(t *testing.T) {
	var written atomic.Int64
	r := newRig(t, func(c net.Conn) {
		defer c.Close()
		buf := make([]byte, 32<<10)
		for i := 0; i < 8<<20/len(buf); i++ { // ready to hand out 8 MiB
			if _, err := c.Write(buf); err != nil {
				return
			}
			written.Add(int64(len(buf)))
		}
	})
	ws := r.connect(t)
	send(t, ws, encodeFrame(frameOPEN, 1, nil))

	// gorilla treats the connection as broken after a read timeout — read from a goroutine
	frames := make(chan sharedFrame, 1024)
	go func() {
		defer close(frames)
		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			fs, _ := parseFrames(msg)
			for _, f := range fs {
				frames <- f
			}
		}
	}()
	var got int64
	quiet := time.NewTimer(1500 * time.Millisecond)
drain:
	for {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("носитель закрыт")
			}
			if f.typ == frameDATA {
				if len(f.payload) > maxDataChunk {
					t.Fatalf("DATA %d > 64 KiB", len(f.payload))
				}
				got += int64(len(f.payload))
				quiet.Reset(1500 * time.Millisecond)
			}
		case <-quiet.C:
			break drain
		}
	}
	if got != streamWindow {
		t.Fatalf("без WINDOW получено %d байт, ожидалось ровно %d", got, streamWindow)
	}

	// the client issues credit — the stream continues
	var delta [4]byte
	binary.BigEndian.PutUint32(delta[:], 1<<20)
	send(t, ws, encodeFrame(frameWINDOW, 1, delta[:]))
	var more int64
	timeout := time.After(5 * time.Second)
	for more < 1<<20 {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("носитель закрыт")
			}
			if f.typ == frameDATA {
				more += int64(len(f.payload))
			}
		case <-timeout:
			t.Fatalf("после WINDOW получено только %d байт", more)
		}
	}
}

func TestBackendCloseSendsClose(t *testing.T) {
	r := newRig(t, func(c net.Conn) { c.Close() })
	ws := r.connect(t)
	send(t, ws, encodeFrame(frameOPEN, 9, nil))
	for {
		fs := recv(t, ws)
		if fs[0].typ == frameCLOSE && fs[0].id == 9 {
			return
		}
	}
}
