package listeners

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/acme/autocert"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
)

// tgwebListener is the Telegram WEB proxy (Telegram Desktop 7.1+ / Android).
//
// The client opens a real HTTPS site in a WebView (browser TLS handshake, a real
// certificate — a censor sees no MTProto on the wire), while MTProxy traffic is
// multiplexed inside a WebSocket carrier. Protocol v1:
//   - bridge = base64url(HMAC-SHA256(key=secret, "tdesktop-web-proxy-bridge-v1\n"+host))
//   - GET /?bridge=... -> one-time bridge page with a bootstrap token
//   - POST /api/v1/session (Bearer bootstrap, body = HELLO) -> WELCOME + session token
//   - WSS /api/v1/ws (Sec-WebSocket-Protocol: tproxy-v1.<token>) -> frames
//     type:u8 | stream:u24 | len:u32 (OPEN/DATA/CLOSE/WINDOW/PING/PONG/HELLO/WELCOME/BYE)
//
// Logical streams are relayed into the mtproto listener (mtglib.ServeConn).
type tgwebListener struct {
	common
	host       string // lowercase hostname
	secret     []byte // 16 bytes of the WEB-proxy secret
	capability string

	// serve hands the raw MTProxy connection to the backend (mtglib). It owns
	// conn and must close it. Replaced in tests.
	serve func(conn net.Conn)

	bsMu      sync.Mutex
	bootstrap map[string]time.Time // one-time bootstrap tokens
	sessMu    sync.Mutex
	sessions  map[string]*tgSession

	upgrader websocket.Upgrader
}

// tgSession is a relay session (one per WebView carrier).
type tgSession struct {
	created  time.Time
	attached bool // the WS carrier is already attached (a second one is forbidden by the spec)
}

// Limits of protocol v1 (PROTOCOL.md) and of the server.
const (
	streamWindow     = 4 << 20          // starting credit per stream in each direction
	maxDataChunk     = 64 << 10         // DATA relay → client is at most 64 KiB
	maxFramePayload  = 1 << 20          // maximum frame payload
	maxBatchFrames   = 4096             // frames in a single WS message
	maxWSMessage     = 4 << 20          // maximum WS message (batch ≤ 2 MiB + headroom)
	maxStreams       = 256              // streams per session
	maxSessions      = 128              // concurrent sessions
	maxClosedIDs     = 4096             // tombstones for closed stream ids
	sessionAttachTTL = 2 * time.Minute  // a session without a WS carrier lives no longer
	wsPingPeriod     = 25 * time.Second // the relay pings the carrier
	wsDeadAfter      = 60 * time.Second // the carrier silent longer than this — we close
	wsWriteTimeout   = 30 * time.Second
)

func newTGWeb(cfg config.ListenerConfig, root *logx.Root, mtgRef func() Listener) (*tgwebListener, error) {
	log := root.Named("tgweb." + cfg.Name)
	secret, err := hex.DecodeString(strings.ToLower(cfg.WebSecret))
	if err != nil || len(secret) != 16 {
		return nil, fmt.Errorf("tgweb web_secret: expected hex of 32 characters (16 bytes)")
	}
	host := strings.ToLower(strings.TrimSpace(cfg.Hostname))
	l := &tgwebListener{
		common:     common{cfg: cfg, log: log},
		host:       host,
		secret:     secret,
		capability: bridgeCapability(secret, host),
		bootstrap:  make(map[string]time.Time),
		sessions:   make(map[string]*tgSession),
		upgrader: websocket.Upgrader{
			CheckOrigin: func(_ *http.Request) bool { return true }, // the origin is not authenticated (per spec)
		},
	}
	l.serve = func(conn net.Conn) {
		backend := mtgRef()
		if backend == nil {
			conn.Close()
			return
		}
		ServeConnNet(backend, conn)
	}
	return l, nil
}

// bridgeCapability computes the capability from the secret and host (per spec).
func bridgeCapability(secret []byte, host string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("tdesktop-web-proxy-bridge-v1\n" + host))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (t *tgwebListener) Kind() string { return "tgweb" }

func (t *tgwebListener) Run(ctx context.Context) error {
	var tlsCfg *tls.Config
	switch t.cfg.TLS.Mode {
	case "acme":
		mgr := &autocert.Manager{
			Cache:      autocert.DirCache(t.cfg.TLS.CacheDir),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(t.host),
		}
		tlsCfg = &tls.Config{GetCertificate: mgr.GetCertificate}
		// HTTP-01: a separate :80 listener
		if t.cfg.TLS.HTTPPort != "" {
			go func() {
				httpSrv := &http.Server{Addr: t.cfg.TLS.HTTPPort, Handler: mgr.HTTPHandler(nil)}
				_ = httpSrv.ListenAndServe()
			}()
		}
	case "cert":
		cert, err := tls.LoadX509KeyPair(t.cfg.TLS.Cert, t.cfg.TLS.Key)
		if err != nil {
			return fmt.Errorf("tls cert: %w", err)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}}
	case "external":
		// TLS terminated externally (nginx/caddy) — we serve plain HTTP
	}

	ln, err := net.Listen("tcp", t.cfg.Listen)
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	t.log.Infof("Telegram WEB proxy listening on %s (host=%s, tls=%s)", t.cfg.Listen, t.host, t.cfg.TLS.Mode)
	t.log.Infof("client link: %s", t.ClientLink())

	h := &http.Server{Handler: http.HandlerFunc(t.serveHTTP)}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = h.Close()
	}()
	t.up.Store(true)
	defer t.up.Store(false)
	return h.Serve(ln)
}

// ClientLink returns a ready-made link for the Telegram client.
func (t *tgwebListener) ClientLink() string {
	return fmt.Sprintf("https://t.me/webproxy?server=%s&secret=%s", t.host, t.cfg.WebSecret)
}

func (t *tgwebListener) serveHTTP(w http.ResponseWriter, req *http.Request) {
	// the only path to the bridge: an exact GET /?bridge=<capability>
	if req.URL.Path == "/" && req.Method == http.MethodGet {
		if b := req.URL.Query().Get("bridge"); b == t.capability {
			t.serveBridge(w, req)
			return
		}
	}
	if strings.HasPrefix(req.URL.Path, "/api/v1/") {
		t.serveAPI(w, req)
		return
	}
	t.servePublic(w, req)
}

// --- bootstrap / bridge page ---

func (t *tgwebListener) serveBridge(w http.ResponseWriter, req *http.Request) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		http.Error(w, "internal", 500)
		return
	}
	bsToken := base64.RawURLEncoding.EncodeToString(token)
	now := time.Now()
	t.bsMu.Lock()
	for k, until := range t.bootstrap { // prune expired ones (under the mutex)
		if now.After(until) {
			delete(t.bootstrap, k)
		}
	}
	if len(t.bootstrap) >= 512 { // cap the number of live bootstraps
		t.bsMu.Unlock()
		w.Header().Set("Retry-After", "1")
		http.Error(w, "overload", http.StatusServiceUnavailable)
		return
	}
	t.bootstrap[bsToken] = now.Add(2 * time.Minute)
	t.bsMu.Unlock()

	page := renderBridgePage(t.host, bsToken)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-DNS-Prefetch-Control", "off")
	w.Header().Set("Content-Security-Policy", page.csp)
	_, _ = w.Write(page.body)
}

// --- API: session + websocket ---

func (t *tgwebListener) serveAPI(w http.ResponseWriter, req *http.Request) {
	switch req.URL.Path {
	case "/api/v1/session":
		if req.Method != http.MethodPost {
			t.notFound(w)
			return
		}
		t.handleSession(w, req)
	case "/api/v1/ws":
		t.handleWS(w, req)
	default:
		t.notFound(w)
	}
}

func (t *tgwebListener) notFound(w http.ResponseWriter) {
	// an authenticated request in a wrong state → a local 404 without caching
	w.Header().Set("Cache-Control", "no-store")
	http.NotFound(w, nil)
}

func (t *tgwebListener) handleSession(w http.ResponseWriter, req *http.Request) {
	bsToken, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok {
		t.notFound(w)
		return
	}

	// body = a single HELLO frame (<=64 bytes); read it whole, anything more is a rejection
	body, err := io.ReadAll(io.LimitReader(req.Body, 65))
	if err != nil || len(body) > 64 {
		t.notFound(w)
		return
	}
	frames, err := parseFrames(body)
	if err != nil || len(frames) != 1 || frames[0].typ != frameHELLO ||
		frames[0].id != 0 || len(frames[0].payload) != 1 || frames[0].payload[0] != 0x01 {
		t.notFound(w)
		return
	}

	now := time.Now()
	t.bsMu.Lock()
	until, ok := t.bootstrap[bsToken]
	if !ok || now.After(until) {
		delete(t.bootstrap, bsToken)
		t.bsMu.Unlock()
		t.notFound(w)
		return
	}
	delete(t.bootstrap, bsToken) // one-time
	t.bsMu.Unlock()

	sessToken := newToken()
	t.sessMu.Lock()
	for k, s := range t.sessions { // sessions whose carrier never attached
		if !s.attached && now.Sub(s.created) > sessionAttachTTL {
			delete(t.sessions, k)
		}
	}
	if len(t.sessions) >= maxSessions {
		t.sessMu.Unlock()
		w.Header().Set("Retry-After", "1")
		http.Error(w, "overload", http.StatusServiceUnavailable)
		return
	}
	t.sessions[sessToken] = &tgSession{created: now}
	t.sessMu.Unlock()

	w.Header().Set("X-Session-Token", sessToken)
	w.Header().Set("X-Down-Cursor", "0")
	w.Header().Set("X-Carrier-Mode", "websocket")
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(encodeFrame(frameWELCOME, 0, nil))
}

func (t *tgwebListener) handleWS(w http.ResponseWriter, req *http.Request) {
	protos := websocket.Subprotocols(req)
	if len(protos) != 1 || !strings.HasPrefix(protos[0], "tproxy-v1.") {
		t.notFound(w)
		return
	}
	sessToken := strings.TrimPrefix(protos[0], "tproxy-v1.")
	t.sessMu.Lock()
	sess, ok := t.sessions[sessToken]
	if ok && sess.attached {
		ok = false // a second carrier for the same session is forbidden
	}
	if ok {
		sess.attached = true
	}
	t.sessMu.Unlock()
	if !ok {
		t.notFound(w)
		return
	}
	// the session lives exactly as long as its carrier
	defer func() {
		t.sessMu.Lock()
		delete(t.sessions, sessToken)
		t.sessMu.Unlock()
	}()

	// the relay must return the EXACT subprotocol of the request (tproxy-v1.<token>);
	// a static Upgrader.Subprotocols does not fit a per-request token.
	ws, err := t.upgrader.Upgrade(w, req, http.Header{"Sec-Websocket-Protocol": {protos[0]}})
	if err != nil {
		return
	}
	t.relayWS(ws)
}

// tgStream is one logical stream: a pipe to the backend plus credit accounting.
//
// Flow control (PROTOCOL.md): each direction starts with a 4 MiB credit.
//   - client → relay: the client sends DATA within the credit; the relay returns
//     WINDOW only after the bytes have been written to the backend (writer goroutine);
//   - relay → client: the pump reads the backend only while the credit issued by
//     the client lasts; a WINDOW from the client replenishes the credit.
type tgStream struct {
	id      uint32
	backend net.Conn // the net.Pipe end handed to the backend (mtglib)
	conn    net.Conn // our end

	mu        sync.Mutex
	cond      *sync.Cond
	sendCred  int64    // how many bytes may still be sent to the client
	recvQueue [][]byte // received from the client, not yet written to the backend
	recvBytes int64    // their total size (≤ streamWindow)
	closed    bool
}

func newTGStream(id uint32, backend, conn net.Conn) *tgStream {
	s := &tgStream{id: id, backend: backend, conn: conn, sendCred: streamWindow}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *tgStream) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.recvQueue, s.recvBytes = nil, 0
	s.mu.Unlock()
	s.cond.Broadcast()
	s.conn.Close()
	s.backend.Close()
}

// enqueue accepts DATA from the client; false means a credit violation (the client sent more than the window).
func (s *tgStream) enqueue(payload []byte) (ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return true // late DATA after close — ignore
	}
	if s.recvBytes+int64(len(payload)) > streamWindow {
		return false
	}
	s.recvQueue = append(s.recvQueue, payload)
	s.recvBytes += int64(len(payload))
	s.cond.Broadcast()
	return true
}

// addCredit applies a WINDOW from the client; false means credit overflow (a violation).
func (s *tgStream) addCredit(delta uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sendCred+int64(delta) > math.MaxInt32 {
		return false
	}
	s.sendCred += int64(delta)
	s.cond.Broadcast()
	return true
}

// writer writes the bytes received from the client to the backend and returns credit.
func (s *tgStream) writer(sendFrame func([]byte) error) {
	for {
		s.mu.Lock()
		for len(s.recvQueue) == 0 && !s.closed {
			s.cond.Wait()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		chunk := s.recvQueue[0]
		s.recvQueue = s.recvQueue[1:]
		s.mu.Unlock()

		// Write blocks until the backend reads it (net.Pipe) — this is the backpressure
		if _, err := s.conn.Write(chunk); err != nil {
			return
		}
		s.mu.Lock()
		s.recvBytes -= int64(len(chunk))
		s.mu.Unlock()
		var delta [4]byte
		binary.BigEndian.PutUint32(delta[:], uint32(len(chunk)))
		if sendFrame(encodeFrame(frameWINDOW, s.id, delta[:])) != nil {
			return
		}
	}
}

// pump reads the backend and sends DATA to the client within the credit it issued.
func (s *tgStream) pump(sendFrame func([]byte) error) (readErr error) {
	buf := make([]byte, maxDataChunk)
	for {
		s.mu.Lock()
		for s.sendCred == 0 && !s.closed {
			s.cond.Wait()
		}
		if s.closed {
			s.mu.Unlock()
			return nil
		}
		limit := int64(len(buf))
		if s.sendCred < limit {
			limit = s.sendCred
		}
		s.mu.Unlock()

		n, err := s.conn.Read(buf[:limit])
		if n > 0 {
			s.mu.Lock()
			s.sendCred -= int64(n)
			s.mu.Unlock()
			if sendFrame(encodeFrame(frameDATA, s.id, buf[:n])) != nil {
				return nil
			}
		}
		if err != nil {
			return err
		}
	}
}

// relayWS multiplexes WebSocket frames <-> logical streams.
func (t *tgwebListener) relayWS(ws *websocket.Conn) {
	defer ws.Close()

	ws.SetReadLimit(maxWSMessage)
	_ = ws.SetReadDeadline(time.Now().Add(wsDeadAfter))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(wsDeadAfter))
	})

	var writeMu sync.Mutex
	sendFrame := func(frame []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		return ws.WriteMessage(websocket.BinaryMessage, frame)
	}

	done := make(chan struct{})
	defer close(done)
	go func() { // the relay pings the carrier; silence longer than wsDeadAfter breaks the read
		tk := time.NewTicker(wsPingPeriod)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				if ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(wsWriteTimeout)) != nil {
					return
				}
			}
		}
	}()

	var mu sync.Mutex
	streams := make(map[uint32]*tgStream)
	closedIDs := make(map[uint32]struct{}) // tombstones: an id must not be reused
	var closedOrder []uint32

	closeStream := func(id uint32) {
		mu.Lock()
		s := streams[id]
		delete(streams, id)
		mu.Unlock()
		if s != nil {
			s.close()
		}
	}
	abortStream := func(id uint32) { // CLOSE to the client + close (CLOSE is an abort, not a half-close)
		_ = sendFrame(encodeFrame(frameCLOSE, id, nil))
		closeStream(id)
	}
	defer func() { // losing the carrier closes all streams
		mu.Lock()
		all := make([]*tgStream, 0, len(streams))
		for _, s := range streams {
			all = append(all, s)
		}
		streams = nil
		mu.Unlock()
		for _, s := range all {
			s.close()
		}
	}()

	open := func(id uint32) {
		mu.Lock()
		_, dup := streams[id]
		_, old := closedIDs[id]
		full := len(streams) >= maxStreams
		if dup || old || full {
			mu.Unlock()
			_ = sendFrame(encodeFrame(frameCLOSE, id, nil))
			return
		}
		c1, c2 := net.Pipe()
		st := newTGStream(id, c2, c1)
		streams[id] = st
		mu.Unlock()

		go t.serve(c2)
		go st.writer(sendFrame)
		go func() {
			if st.pump(sendFrame) != nil { // the backend closed/died → CLOSE to the client
				mu.Lock()
				_, still := streams[id]
				if still {
					delete(streams, id)
					closedIDs[id] = struct{}{}
					closedOrder = append(closedOrder, id)
					if len(closedOrder) > maxClosedIDs {
						delete(closedIDs, closedOrder[0])
						closedOrder = closedOrder[1:]
					}
				}
				mu.Unlock()
				if still {
					_ = sendFrame(encodeFrame(frameCLOSE, id, nil))
				}
				st.close()
			}
		}()
	}
	markClosed := func(id uint32) {
		mu.Lock()
		if _, ok := closedIDs[id]; !ok {
			closedIDs[id] = struct{}{}
			closedOrder = append(closedOrder, id)
			if len(closedOrder) > maxClosedIDs {
				delete(closedIDs, closedOrder[0])
				closedOrder = closedOrder[1:]
			}
		}
		mu.Unlock()
	}

	for {
		mt, msg, err := ws.ReadMessage()
		if err != nil || mt != websocket.BinaryMessage {
			return // the carrier died / a text message — the session is closed
		}
		_ = ws.SetReadDeadline(time.Now().Add(wsDeadAfter))
		frames, err := parseFrames(msg)
		if err != nil || len(frames) > maxBatchFrames {
			return
		}
		for _, f := range frames {
			switch f.typ {
			case frameOPEN:
				if f.id == 0 || len(f.payload) != 0 {
					return
				}
				open(f.id)

			case frameDATA:
				if f.id == 0 || len(f.payload) == 0 {
					return
				}
				mu.Lock()
				s := streams[f.id]
				mu.Unlock()
				if s == nil {
					continue // late DATA after close (CLOSE race)
				}
				if !s.enqueue(f.payload) { // credit exceeded — a violation for this stream
					markClosed(f.id)
					abortStream(f.id)
				}

			case frameWINDOW:
				if f.id == 0 || len(f.payload) != 4 {
					return
				}
				delta := binary.BigEndian.Uint32(f.payload)
				if delta == 0 {
					return
				}
				mu.Lock()
				s := streams[f.id]
				mu.Unlock()
				if s != nil && !s.addCredit(delta) {
					markClosed(f.id)
					abortStream(f.id)
				}

			case frameCLOSE:
				markClosed(f.id)
				closeStream(f.id)

			case framePONG:
				// the relay sends no PING (liveness is the WS ping/pong)

			default:
				return // an unknown/invalid frame from the client — protocol error
			}
		}
	}
}

// servePublic serves an ordinary site for all other requests (camouflage).
func (t *tgwebListener) servePublic(w http.ResponseWriter, req *http.Request) {
	if t.cfg.PublicDir != "" {
		path := filepath.Join(t.cfg.PublicDir, filepath.Clean("/"+req.URL.Path))
		if data, err := os.ReadFile(path); err == nil {
			http.ServeContent(w, req, filepath.Base(path), time.Now(), strings.NewReader(string(data)))
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>%s</title></head>
<body><h1>It works</h1><p>Proxy hub is running.</p></body></html>`, t.host)
}

// --- frames ---

const (
	frameOPEN    = 0x01
	frameDATA    = 0x02
	frameCLOSE   = 0x03
	frameWINDOW  = 0x04
	framePING    = 0x05
	framePONG    = 0x06
	frameHELLO   = 0x10
	frameWELCOME = 0x11
	frameBYE     = 0x1f
)

// sharedFrame is type:u8 | stream_id:u24 | payload_length:u32 | payload.
type sharedFrame struct {
	typ     byte
	id      uint32
	payload []byte
}

func parseFrames(data []byte) ([]sharedFrame, error) {
	var out []sharedFrame
	off := 0
	for off < len(data) {
		if len(data)-off < 8 {
			return nil, fmt.Errorf("frame: incomplete header")
		}
		typ := data[off]
		id := uint32(data[off+1])<<16 | uint32(data[off+2])<<8 | uint32(data[off+3])
		l := int(data[off+4])<<24 | int(data[off+5])<<16 | int(data[off+6])<<8 | int(data[off+7])
		off += 8
		if l > maxFramePayload {
			return nil, fmt.Errorf("frame: payload too long %d", l)
		}
		if len(data)-off < l {
			return nil, fmt.Errorf("frame: incomplete payload")
		}
		payload := data[off : off+l]
		off += l
		out = append(out, sharedFrame{typ: typ, id: id, payload: payload})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("frame: empty batch")
	}
	return out, nil
}

func encodeFrame(typ byte, id uint32, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	out[0] = typ
	out[1] = byte(id >> 16)
	out[2] = byte(id >> 8)
	out[3] = byte(id)
	l := len(payload)
	out[4] = byte(l >> 24)
	out[5] = byte(l >> 16)
	out[6] = byte(l >> 8)
	out[7] = byte(l)
	copy(out[8:], payload)
	return out
}

// newToken is an opaque 32-byte token (43 base64url chars): 16 bytes of nonce +
// 16 bytes of truncated HMAC (the signing key is a random per-process key). Session
// authenticity is established by the sessions table; the MAC merely matches the
// token shape from the spec.
var processSignKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return k
}()

func newToken() string {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	mac := hmac.New(sha256.New, processSignKey)
	mac.Write([]byte("tproxy-server-token-v1\x00"))
	mac.Write([]byte{2}) // kind = session
	mac.Write(nonce)
	return base64.RawURLEncoding.EncodeToString(append(nonce, mac.Sum(nil)[:16]...))
}
