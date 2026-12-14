package listeners

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/9seconds/mtg/v2/essentials"
	"github.com/9seconds/mtg/v2/mtglib"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// netConn is an alias for builders.go.
type netConn = net.Conn

// mtprotoListener is an MTProto proxy (Telegram) built on mtglib.
// Every connection to a DC is routed through the router: per IP rules
// (telegram CIDR) traffic goes to the selected external proxy, by default —
// directly (lesson: MTProto is incompatible with vision-flow, so for Telegram
// configure an output without flow or use amneziawg).
type mtprotoListener struct {
	common
	secret string
	proxy  *mtglib.Proxy
}

func newMTProto(cfg config.ListenerConfig, r *router.Router, root *logx.Root) (*mtprotoListener, error) {
	secret, err := mtglib.ParseSecret(cfg.Secret)
	if err != nil {
		return nil, fmt.Errorf("mtproto secret: %w", err)
	}
	l := &mtprotoListener{
		common: common{cfg: cfg, router: r, log: root.Named("mtproto." + cfg.Name)},
		secret: cfg.Secret,
	}

	net := &routedNetwork{router: r, log: l.log}
	l.proxy, err = mtglib.NewProxy(mtglib.ProxyOpts{
		Secret:           secret,
		Network:          net,
		AntiReplayCache:  newAntiReplayCache(10 * time.Minute),
		IPBlocklist:      nopBlocklist{},      // block no one
		IPAllowlist:      allowAllBlocklist{}, // allow everyone
		EventStream:      &eventStream{log: l.log},
		Logger:           &mtgLogger{log: l.log},
		Concurrency:      4096,
		PreferIP:         "prefer-ipv4",
		HandshakeTimeout: 10 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (m *mtprotoListener) Kind() string { return "mtproto" }

func (m *mtprotoListener) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", m.cfg.Listen)
	if err != nil {
		return err
	}
	m.log.Infof("MTProto listening on %s", m.cfg.Listen)
	m.up.Store(true)
	defer m.up.Store(false)
	go func() {
		<-ctx.Done()
		m.proxy.Shutdown()
		_ = ln.Close()
	}()
	return m.proxy.Serve(ln)
}

// tgLink returns the client-facing tg://proxy link for app configuration.
// When bound to all interfaces/loopback, advertising zeros or 127.0.0.1 is
// useless to the client — substitute the address of the interface with an outbound route.
func (m *mtprotoListener) tgLink(host string) string {
	server := m.cfg.Listen
	if host != "" {
		server = host
	}
	parts := strings.Split(server, ":")
	serverHost, port := parts[0], parts[1]
	switch serverHost {
	case "", "0.0.0.0", "::", "127.0.0.1", "localhost":
		if ip, ok := outboundIP(); ok {
			serverHost = ip
		}
	}
	return fmt.Sprintf("tg://proxy?server=%s&port=%s&secret=%s", serverHost, port, m.secret)
}

// outboundIP returns the local address of the interface with an outbound route
// (UDP — no packet is actually sent).
func outboundIP() (string, bool) {
	c, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("udp", "8.8.8.8:53")
	if err != nil {
		return "", false
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return ua.IP.String(), true
	}
	return "", false
}

// --- routedNetwork: mtglib.Network on top of the router ---

type routedNetwork struct {
	router *router.Router
	log    *logx.Logger
}

// dialOut connects through the router (the target is a Telegram server IP).
func (n *routedNetwork) dialOut(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("mtproto: expected IP, got %q", host)
	}
	if ip.To4() == nil {
		// AWG tunnels (peer confs) are v4-only: netstack has no v6 route,
		// a v6 dial yields timeouts/"no route" and burns mtglib retries.
		return nil, fmt.Errorf("mtproto: v6 target %q unreachable (v4-only tunnel), skipping", host)
	}
	out := n.router.Resolve("", ip)
	return out.DialContext(ctx, network, net.JoinHostPort(host, port))
}

func (n *routedNetwork) Dial(network, address string) (essentials.Conn, error) {
	return n.DialContext(context.Background(), network, address)
}

func (n *routedNetwork) DialContext(ctx context.Context, network, address string) (essentials.Conn, error) {
	conn, err := n.dialOut(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return wrapEssentials(conn), nil
}

func (n *routedNetwork) MakeHTTPClient(dial func(ctx context.Context, network, address string) (essentials.Conn, error)) *http.Client {
	dialFn := func(ctx context.Context, network, address string) (net.Conn, error) {
		if dial != nil {
			return n.dialOut(ctx, network, address)
		}
		return n.dialOut(ctx, network, address)
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           dialFn,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
		Timeout: 30 * time.Second,
	}
}

func (n *routedNetwork) NativeDialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second}
}

// wrapEssentials is a half-close wrapper for connections lacking CloseRead/CloseWrite.
type essentialsWrap struct {
	net.Conn
	cr func() error
	cw func() error
}

func (w *essentialsWrap) CloseRead() error  { return w.cr() }
func (w *essentialsWrap) CloseWrite() error { return w.cw() }

func wrapEssentials(c net.Conn) essentials.Conn {
	type cr interface{ CloseRead() error }
	type cw interface{ CloseWrite() error }
	w := &essentialsWrap{Conn: c, cr: func() error { return nil }, cw: func() error { return nil }}
	if t, ok := c.(cr); ok {
		w.cr = t.CloseRead
	}
	if t, ok := c.(cw); ok {
		w.cw = t.CloseWrite
	}
	return w
}

// --- anti-replay cache ---

type antiReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
	ttl  time.Duration
}

func newAntiReplayCache(ttl time.Duration) *antiReplayCache {
	c := &antiReplayCache{seen: make(map[string]time.Time), ttl: ttl}
	go c.gc()
	return c
}

func (c *antiReplayCache) gc() {
	for range time.Tick(time.Minute) {
		c.mu.Lock()
		for k, t := range c.seen {
			if time.Since(t) > c.ttl {
				delete(c.seen, k)
			}
		}
		c.mu.Unlock()
	}
}

func (c *antiReplayCache) SeenBefore(data []byte) bool {
	key := string(data)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[key]; ok {
		return true
	}
	c.seen[key] = time.Now()
	return false
}

// --- IP list stubs ---

type nopBlocklist struct{}

func (nopBlocklist) Contains(net.IP) bool { return false }
func (nopBlocklist) Run(time.Duration)    {}
func (nopBlocklist) Shutdown()            {}

type allowAllBlocklist struct{}

func (allowAllBlocklist) Contains(net.IP) bool { return true }
func (allowAllBlocklist) Run(time.Duration)    {}
func (allowAllBlocklist) Shutdown()            {}

// --- event stream → logs ---

type eventStream struct{ log *logx.Logger }

func (e *eventStream) Send(_ context.Context, ev mtglib.Event) {
	switch t := ev.(type) {
	case mtglib.EventStart:
		e.log.Debugf("stream %s: client %s", t.StreamID(), t.RemoteIP)
	case mtglib.EventConnectedToDC:
		e.log.Debugf("stream %s: connected to DC%d (%s)", t.StreamID(), t.DC, t.RemoteIP)
	case mtglib.EventTraffic:
		e.log.Debugf("stream %s: %d bytes", t.StreamID(), t.Traffic)
	case mtglib.EventFinish:
		e.log.Debugf("stream %s: finished", t.StreamID())
	case mtglib.EventReplayAttack:
		e.log.Warnf("stream %s: replay attack", t.StreamID())
	case mtglib.EventConcurrencyLimited:
		e.log.Warnf("stream %s: connection limit reached", t.StreamID())
	case mtglib.EventIPBlocklisted:
		e.log.Warnf("stream %s: IP in blocklist", t.StreamID())
	}
}

// --- mtglib.Logger → logx ---

type mtgLogger struct{ log *logx.Logger }

func (m *mtgLogger) Named(name string) mtglib.Logger       { return &mtgLogger{log: m.log.Named(name)} }
func (m *mtgLogger) BindInt(string, int) mtglib.Logger     { return m }
func (m *mtgLogger) BindStr(string, string) mtglib.Logger  { return m }
func (m *mtgLogger) BindJSON(string, string) mtglib.Logger { return m }
func (m *mtgLogger) Printf(format string, args ...any)     { m.log.Infof(format, args...) }
func (m *mtgLogger) Info(msg string)                       { m.log.Infof("%s", msg) }
func (m *mtgLogger) InfoError(msg string, err error)       { m.log.Infof("%s: %v", msg, err) }
func (m *mtgLogger) Warning(msg string)                    { m.log.Warnf("%s", msg) }
func (m *mtgLogger) WarningError(msg string, err error)    { m.log.Warnf("%s: %v", msg, err) }
func (m *mtgLogger) Debug(msg string)                      { m.log.Debugf("%s", msg) }
func (m *mtgLogger) DebugError(msg string, err error)      { m.log.Debugf("%s: %v", msg, err) }
