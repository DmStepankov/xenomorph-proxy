// wstun is the server-side WSS tunnel listener (the far end of the wss plugin):
// TLS termination (external/acme/cert, same as tgweb), a WS upgrade with a token
// in the path (constant-time), the first frame = target address (vless format,
// the mirror decoder of encodeAddrVless), then a transparent WS↔TCP relay.
// Deployed on a hub the client cannot reach directly (behind Cloudflare).
package listeners

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/acme/autocert"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

const (
	// wstunMaxConns — concurrent tunnels (exhaustion protection)
	wstunMaxConns = 256
	// wstunFrameLimit — maximum WS frame
	wstunFrameLimit = 1 << 20
	// wstunPingInterval / wstunIdleTimeout — keepalive (symmetric with the client)
	wstunPingInterval = 25 * time.Second
	wstunIdleTimeout  = 90 * time.Second
	// wstunDialTimeout — for connecting to the target
	wstunDialTimeout = 10 * time.Second
)

type wstunListener struct {
	common
	srv      *http.Server
	bound    atomic.Value // string — the actual address after binding
	allowed  atomic.Int64 // active tunnels
	conns    atomic.Uint64
	rejected atomic.Uint64
}

func newWSTun(cfg config.ListenerConfig, r *router.Router, log *logx.Logger) Listener {
	return &wstunListener{common: common{cfg: cfg, router: r, log: log}}
}

func (w *wstunListener) Kind() string { return "wstun" }

func (w *wstunListener) Addr() string {
	if b, ok := w.bound.Load().(string); ok && b != "" {
		return b
	}
	return w.cfg.Listen
}

func (w *wstunListener) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", w.cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	w.bound.Store(ln.Addr().String())
	switch w.cfg.TLS.Mode {
	case "", "external":
		// TLS is terminated by the outer layer (for tests and CF tunnels)
	case "cert":
		pair, err := tls.LoadX509KeyPair(w.cfg.TLS.Cert, w.cfg.TLS.Key)
		if err != nil {
			return fmt.Errorf("tls cert: %w", err)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{pair}})
	case "acme":
		mgr := &autocert.Manager{
			Cache:      autocert.DirCache(w.cfg.TLS.CacheDir),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(w.cfg.Hostname),
		}
		ln = tls.NewListener(ln, &tls.Config{GetCertificate: mgr.GetCertificate})
	default:
		return fmt.Errorf("wstun: неизвестный tls.mode %q", w.cfg.TLS.Mode)
	}

	w.srv = &http.Server{
		Handler:           http.HandlerFunc(w.handle),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       wstunIdleTimeout,
	}
	w.up.Store(true)
	defer w.up.Store(false)
	go func() {
		<-ctx.Done()
		_ = w.srv.Close()
	}()
	if err := w.srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (w *wstunListener) handle(rw http.ResponseWriter, req *http.Request) {
	// the token in the path — constant-time
	tok := trimLeadSlash(req.URL.Path)
	if len(tok) != len(w.cfg.Secret) ||
		subtle.ConstantTimeCompare([]byte(tok), []byte(w.cfg.Secret)) != 1 {
		w.rejected.Add(1)
		w.log.Infof("wstun: отказ (неверный токен) от %s", req.RemoteAddr)
		http.Error(rw, "forbidden", http.StatusForbidden)
		return
	}
	if w.allowed.Load() >= wstunMaxConns {
		w.rejected.Add(1)
		http.Error(rw, "busy", http.StatusServiceUnavailable)
		return
	}

	up := websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true }, // the client is not a browser
		Error: func(rw http.ResponseWriter, _ *http.Request, code int, err error) {
			http.Error(rw, http.StatusText(code), code)
			_ = err
		},
	}
	ws, err := up.Upgrade(rw, req, nil)
	if err != nil {
		return // Upgrade has already replied with the error
	}
	defer ws.Close()
	ws.SetReadLimit(wstunFrameLimit)

	// the first frame = the target address (vless format)
	if err := ws.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return
	}
	_, msg, err := ws.ReadMessage()
	if err != nil {
		return
	}
	host, port, err := decodeAddrWss(msg)
	if err != nil {
		w.replyErr(ws, err.Error())
		return
	}
	if !w.cfg.AllowPrivate && checkPrivate(host) {
		w.replyErr(ws, "цель в приватной сети запрещена")
		return
	}

	dctx, cancel := context.WithTimeout(context.Background(), wstunDialTimeout)
	defer cancel()
	target, out, outName, err := dialTarget(dctx, w.router, host, fmt.Sprintf("%d", port), w.cfg.AllowPrivate)
	if err != nil {
		w.log.Infof("wstun: dial %s: %v", host, err)
		w.replyErr(ws, err.Error())
		return
	}
	defer target.Close()
	w.allowed.Add(1)
	w.conns.Add(1)
	defer w.allowed.Add(-1)
	w.log.Infof("wstun: туннель к %s:%d (через %s)", host, port, outName)
	_ = out

	// WS↔TCP relay until either side closes
	c := newWSTunConn(ws)
	relay(c, target)
}

func (w *wstunListener) replyErr(ws *websocket.Conn, text string) {
	_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = ws.WriteMessage(websocket.BinaryMessage, append([]byte{0x00}, []byte(text)...))
}

// trimLeadSlash returns the path without the leading "/".
func trimLeadSlash(p string) string {
	if len(p) > 0 && p[0] == '/' {
		return p[1:]
	}
	return p
}

// decodeAddrWss is the mirror decoder of outputs.encodeAddrVless:
// ATYP 1=IPv4, 2=domain, 3=IPv6; the first 2 bytes are the BE port.
func decodeAddrWss(msg []byte) (host string, port int, err error) {
	if len(msg) < 3 {
		return "", 0, fmt.Errorf("кадр адреса слишком короткий")
	}
	port = int(binary.BigEndian.Uint16(msg[0:2]))
	atyp, rest := msg[2], msg[3:]
	switch atyp {
	case 1:
		if len(rest) != 4 {
			return "", 0, fmt.Errorf("IPv4: ожидалось 4 байта")
		}
		host = net.IP(rest).String()
	case 2:
		if len(rest) < 1 || len(rest[1:]) != int(rest[0]) {
			return "", 0, fmt.Errorf("домен: некорректная длина")
		}
		host = string(rest[1:])
	case 3:
		if len(rest) != 16 {
			return "", 0, fmt.Errorf("IPv6: ожидалось 16 байт")
		}
		host = net.IP(rest).String()
	default:
		return "", 0, fmt.Errorf("неизвестный ATYP %d", atyp)
	}
	return host, port, nil
}
