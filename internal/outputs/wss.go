// wss — the client plugin of the WSS tunnel behind a CDN (level II of the
// transport hopper). The client connects to the domain behind Cloudflare
// (not to the server's direct IPs!), performs a WebSocket upgrade with the
// token in the path, sends the target address as the first frame (vless
// format, see encodeAddrVless), and then relays bytes transparently.
// To TSPU this is a TLS session to CDN IPs — the dark phase of the direct IPs is not visible.
//
// uTLS fingerprint: the upgrade record is written manually over a uTLS
// connection (gorilla.Dialer cannot do custom TLS); the framing is gorilla.Dialer.
package outputs

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

const (
	// wssPingInterval keeps Cloudflare's idle timeout (~100s) alive
	wssPingInterval = 25 * time.Second
	// wssIdleTimeout — silence from the other side longer than this = disconnect
	wssIdleTimeout = 90 * time.Second
	// wssFrameLimit — the maximum WS frame size (memory protection)
	wssFrameLimit = 1 << 20
	// wsGUID — the magic string of Sec-WebSocket-Accept (RFC 6455)
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

type wssOutput struct {
	name string
	u    *url.URL // wss://host[:port]/<token>
	fp   string   // uTLS fingerprint ("native" = plain crypto/tls)
	log  *logx.Logger

	dialFn func(ctx context.Context, addr string) (net.Conn, error) // test hook: the connection for the upgrade

	dials     atomic.Uint64
	failed    atomic.Uint64
	lastError atomic.Value // string
	lastErrAt atomic.Value // time.Time
}

// NewWSS — the client factory (exported for end-to-end chain tests).
func NewWSS(cfg config.OutputConfig, log *logx.Logger) (router.Output, error) {
	if cfg.WSSUrl == "" {
		return nil, fmt.Errorf("url is not set (wss://host[:port]/<token>)")
	}
	u, err := url.Parse(cfg.WSSUrl)
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}
	if u.Scheme != "wss" && u.Scheme != "ws" {
		return nil, fmt.Errorf("scheme %q: wss:// is required (ws is for tests only)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("url has no host")
	}
	if len(strings.TrimPrefix(u.Path, "/")) < 32 {
		return nil, fmt.Errorf("token in path: minimum 32 characters")
	}
	if u.Port() == "" {
		u.Host = u.Host + ":443"
	}
	w := &wssOutput{name: cfg.Name, u: u, fp: cfg.Fingerprint, log: log}
	if u.Scheme == "ws" {
		// test mode: no TLS
		w.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", addr)
		}
	} else {
		w.dialFn = w.dialTLS
	}
	return w, nil
}

// dialTLS — a TLS connection to the CDN domain. The camouflage is Cloudflare
// itself (the client talks to CF IPs under the domain's SNI), so uTLS is not
// needed: plain crypto/tls with a hard ALPN of http/1.1 — the WS upgrade
// requires HTTP/1.1 (uTLS fingerprints pull ALPN h2 and break the upgrade).
// IPv4 is forced: the v6 path to CF through TSPU is unreliable (observation
// 13.12: the first connection is fine, subsequent ones hang).
func (w *wssOutput) dialTLS(ctx context.Context, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	d := tls.Dialer{
		Config:    &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}},
		NetDialer: &net.Dialer{Timeout: 15 * time.Second},
	}
	return d.DialContext(ctx, "tcp4", addr)
}

func (w *wssOutput) Name() string { return w.name }
func (w *wssOutput) Kind() string { return "wss" }

func (w *wssOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("wss: network %q is not supported", network)
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("wss: address %q: %w", addr, err)
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, err
	}

	// gorilla dials via NetDialTLSContext (dialFn); a separate pre-dial is not
	// needed: previously an extra TLS connection was opened and thrown away here
	// (a double handshake + a socket leak until GC)

	d := websocket.Dialer{
		// for wss, gorilla assumes the TLS handshake was done in the hook
		NetDialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return w.dialFn(ctx, w.u.Host)
		},
		HandshakeTimeout: 20 * time.Second,
	}
	ws, resp, err := d.DialContext(ctx, w.u.String(), nil)
	if err != nil {
		w.failed.Add(1)
		status := "-"
		if resp != nil {
			status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		}
		w.setErr(fmt.Sprintf("upgrade: %v (response: %s)", err, status))
		return nil, fmt.Errorf("wss: upgrade %q: %v (response: %s)", w.u.Host, err, status)
	}
	ws.SetReadLimit(wssFrameLimit)

	// target address — the first frame (vless format)
	enc, err := encodeAddrVless(host, port)
	if err != nil {
		ws.Close()
		w.failed.Add(1)
		return nil, err
	}
	if err := ws.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		ws.Close()
		return nil, err
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, enc); err != nil {
		ws.Close()
		w.failed.Add(1)
		w.setErr("address frame: " + err.Error())
		return nil, fmt.Errorf("wss: address frame: %w", err)
	}

	w.dials.Add(1)
	return newWSNetConn(ws, w.log, w.name), nil
}

// wsUpgrade removed: gorilla.Dialer performs the handshake itself over the
// connection from NetDialTLSContext (gorilla docs: "Dial assumes the TLS handshake is
// done there").

func (w *wssOutput) Healthy() bool {
	return w.LastError() == "" || time.Since(w.lastErrTime()) > time.Minute
}
func (w *wssOutput) LastError() string {
	if msg, ok := w.lastError.Load().(string); ok {
		return msg
	}
	return ""
}
func (w *wssOutput) lastErrTime() time.Time {
	if t, ok := w.lastErrAt.Load().(time.Time); ok {
		return t
	}
	return time.Time{}
}
func (w *wssOutput) setErr(msg string) {
	w.lastError.Store(msg)
	w.lastErrAt.Store(time.Now())
}
func (w *wssOutput) Dials() uint64  { return w.dials.Load() }
func (w *wssOutput) Failed() uint64 { return w.failed.Load() }
