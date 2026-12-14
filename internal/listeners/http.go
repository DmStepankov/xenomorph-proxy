// Package listeners — the hub's inbound interfaces: http, socks5, mtproto, tgweb.
package listeners

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// Listener is an inbound interface.
type Listener interface {
	Name() string
	Addr() string
	Kind() string
	Healthy() bool
	Run(ctx context.Context) error
}

// common holds the fields shared by all listeners.
type common struct {
	cfg    config.ListenerConfig
	router *router.Router
	log    *logx.Logger
	up     atomic.Bool
}

func (c *common) Name() string  { return c.cfg.Name }
func (c *common) Addr() string  { return c.cfg.Listen }
func (c *common) Healthy() bool { return c.up.Load() }

// serveLoop is the standard accept loop with panic recovery.
func serveLoop(ctx context.Context, ln net.Listener, log *logx.Logger, handle func(net.Conn)) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			log.Errorf("accept: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Errorf("panic on connection: %v", r)
				}
				conn.Close()
			}()
			handle(conn)
		}()
	}
}

// checkPrivate guards against pivoting into private networks through a publicly listening hub.
func checkPrivate(host string) bool {
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		// a hostname — do not block it (routing is rule-based); blocking private
		// DNS names here would be wrong (corporate networks have internal domains)
		return false
	}
	private := []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"169.254.0.0/16", "100.64.0.0/10", "::1/128", "fe80::/10", "fc00::/7",
	}
	for _, p := range private {
		prefix := netip.MustParsePrefix(p)
		addr, ok := netip.AddrFromSlice(ips[0].To16())
		if !ok {
			continue
		}
		if ips[0].To4() != nil {
			addr = addr.Unmap()
		}
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// dialTarget is the shared CONNECT/target logic: resolve output → dial.
// Returns the upstream connection, the plugin itself and its name, or an error
// (the listener decides how to answer the client).
func dialTarget(ctx context.Context, r *router.Router, host, port string, allowPrivate bool) (net.Conn, router.Output, string, error) {
	if port == "" {
		port = "80"
	}
	target := net.JoinHostPort(host, port)
	if !allowPrivate && checkPrivate(host) {
		return nil, nil, "", fmt.Errorf("private network target forbidden (allow_private=false)")
	}
	ip := net.ParseIP(host)
	out := r.Resolve(host, ip)
	conn, err := out.DialContext(ctx, "tcp", target)
	return conn, out, out.Name(), err
}

// relay pumps data both ways until either side closes.
// Once the first direction finishes, both are closed — this unblocks the other copy.
func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
}

// httpListener is an HTTP proxy (CONNECT + absolute URI).
type httpListener struct {
	common
}

func newHTTP(cfg config.ListenerConfig, r *router.Router, log *logx.Logger) *httpListener {
	return &httpListener{common{cfg: cfg, router: r, log: log}}
}

func (h *httpListener) Kind() string { return "http" }

func (h *httpListener) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", h.cfg.Listen)
	if err != nil {
		return err
	}
	h.log.Infof("HTTP proxy listening on %s", h.cfg.Listen)
	h.up.Store(true)
	defer h.up.Store(false)
	serveLoop(ctx, ln, h.log, h.handle)
	return nil
}

func (h *httpListener) handle(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(reqLine)
	if len(fields) < 3 {
		return
	}
	method, target := fields[0], fields[1]
	proto := "HTTP/1.1"
	if len(fields) >= 3 {
		proto = fields[2]
	}

	// request headers are read ONCE (needed for forwarding over plain HTTP)
	var headers strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "" {
			break
		}
		headers.WriteString(line)
		if line == "\r\n" {
			break
		}
	}

	ctx := context.Background()
	switch method {
	case "CONNECT":
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		up, _, outName, err := dialTarget(ctx, h.router, host, port, h.cfg.AllowPrivate)
		if err != nil {
			h.log.Warnf("CONNECT %s: %v", target, err)
			fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		_ = conn.SetDeadline(time.Time{})
		h.log.Infof("CONNECT %s -> %s", target, outName)
		fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relay(conn, up)
		up.Close()
	default:
		// plain HTTP: an absolute URI of the form http://host:port/path.
		// To an HTTP-proxy plugin (bearer/kerberos) we pass the absolute-form as is;
		// for a transparent plugin (direct/vless/awg — the target receives the bytes
		// as is) we rewrite to origin-form ("POST /api"): an absolute URI is valid
		// only client→proxy, target servers reply 414 to it.
		if !strings.HasPrefix(target, "http://") {
			fmt.Fprintf(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
			return
		}
		rest := strings.TrimPrefix(target, "http://")
		slash := strings.IndexByte(rest, '/')
		hostPart := rest
		originPath := "/"
		if slash >= 0 {
			hostPart = rest[:slash]
			originPath = rest[slash:]
		}
		host, port, err := net.SplitHostPort(hostPart)
		if err != nil {
			host, port = hostPart, "80"
		}
		up, out, outName, err := dialTarget(ctx, h.router, host, port, h.cfg.AllowPrivate)
		if err != nil {
			h.log.Warnf("%s %s: %v", method, target, err)
			fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		_ = conn.SetDeadline(time.Time{})
		h.log.Infof("%s %s -> %s", method, target, outName)
		reqTarget := target
		switch out.Kind() {
		case "bearer", "kerberos": // upstream is an HTTP proxy: absolute-form is required
		default:
			reqTarget = originPath
		}
		if _, err := up.Write([]byte(method + " " + reqTarget + " " + proto + "\r\n" + headers.String())); err != nil {
			up.Close()
			return
		}
		go func() { _, _ = io.Copy(up, br); io.Copy(up, conn) }()
		io.Copy(conn, up)
		up.Close()
	}
}
