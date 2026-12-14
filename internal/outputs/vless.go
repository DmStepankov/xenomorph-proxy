package outputs

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// vlessOutput — the VLESS (+ Reality) output plugin. The connection to the
// server is made directly; the target address (including the domain) is passed
// to the server — DNS is resolved at the exit, local DNS is not involved.
//
// IMPORTANT: implemented with flow="" (no XTLS vision). The vision detector is
// incompatible with MTProto (Telegram hangs) — this same plugin is safe to use
// for Telegram traffic.
type vlessOutput struct {
	name      string
	cfg       config.OutputConfig
	rc        *realityConfig
	log       *logx.Logger
	lastError atomic.Value // string
	lastErrAt atomic.Value // time.Time
	lastGood  atomic.Value // string — address of the last successful attempt (sticky)
	stats
	dialFn    func(ctx context.Context, server, addr string) (net.Conn, error) // for testability
	probeOnce sync.Once
}

func newVless(cfg config.OutputConfig, log *logx.Logger) (*vlessOutput, error) {
	rc, err := parseRealityConfig(cfg.PublicKey, cfg.ShortID, cfg.ServerName, cfg.Fingerprint)
	if err != nil {
		return nil, err
	}
	rc.FragmentSize = normalizeFragmentSize(cfg.Fragment.Size)
	rc.FragmentDelay = normalizeFragmentDelay(cfg.Fragment.Delay)
	// Extreme values are not forbidden (operator's manual experiments),
	// but we warn: <64 is uselessly small, >1400 causes MTU fragmentation.
	if s := cfg.Fragment.Size; s != 0 && (s < 64 || s > 1400) {
		log.Warnf("vless %q: fragment.size=%d — extreme value (<64 is uselessly small, >1400 causes MTU fragmentation)", cfg.Name, s)
	}
	if len(cfg.UUID) != 16 {
		// hyphenated UUID string — normalize to 16 bytes right away
		uid, perr := parseUUID(cfg.UUID)
		if perr != nil {
			return nil, perr
		}
		cfg.UUID = string(uid)
	}
	vo := &vlessOutput{name: cfg.Name, cfg: cfg, rc: rc, log: log}
	vo.dialFn = vo.dialServer
	return vo, nil
}

func (v *vlessOutput) Name() string { return v.name }
func (v *vlessOutput) Kind() string { return "vless" }
func (v *vlessOutput) Healthy() bool {
	return v.LastError() == "" || time.Since(v.lastErrTime()) > time.Minute
}
func (v *vlessOutput) LastError() string {
	if msg, ok := v.lastError.Load().(string); ok {
		return msg
	}
	return ""
}
func (v *vlessOutput) lastErrTime() time.Time {
	if t, ok := v.lastErrAt.Load().(time.Time); ok {
		return t
	}
	return time.Time{}
}
func (v *vlessOutput) Dials() uint64  { return atomic.LoadUint64(&v.dials) }
func (v *vlessOutput) Failed() uint64 { return atomic.LoadUint64(&v.failed) }

// dialAttemptTimeout — timeout of a single dial attempt (TCP + Reality + the
// VLESS header); a dead address does not eat up the dial budget.
const dialAttemptTimeout = 2 * time.Second

// probeInterval — period of the background probe of the primary address.
const probeInterval = time.Minute

// startPrimaryProbe — scheduler of primary-address probes (lazy, on the first
// dial). The probe's goal: restore the primary address to priority when a TSPU
// window opens; the probe does not affect active connections.
func (v *vlessOutput) startPrimaryProbe() {
	v.probeOnce.Do(func() {
		if len(v.cfg.FallbackServers) == 0 {
			return
		}
		go func() {
			tick := time.NewTicker(probeInterval)
			defer tick.Stop()
			for range tick.C {
				v.probePrimary()
			}
		}()
	})
}

// probePrimary — a single probe of the primary address; only if sticky ≠ primary.
func (v *vlessOutput) probePrimary() {
	primary := v.cfg.Server
	g, _ := v.lastGood.Load().(string)
	if g == "" || g == primary {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialAttemptTimeout)
	defer cancel()
	if _, err := v.dialFn(ctx, primary, primary); err == nil {
		v.lastGood.Store(primary)
	}
}

func (v *vlessOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("vless: network %q is not supported", network)
	}

	addrs := v.addresses()
	v.startPrimaryProbe()
	var lastErr error
	for i, server := range addrs {
		started := time.Now()
		conn, err := v.dialFn(ctx, server, addr)
		if err != nil {
			lastErr = err
			if g, _ := v.lastGood.Load().(string); g == server {
				v.lastGood.Store("") // sticky address died — reset, retry from the start
			}
			continue
		}
		atomic.AddUint64(&v.dials, 1)
		v.lastGood.Store(server)
		v.log.Debugf("CONNECT %s: %s (attempt %d/%d, %v)", addr, server, i+1, len(addrs), time.Since(started))
		return conn, nil
	}
	atomic.AddUint64(&v.failed, 1)
	v.setErr(fmt.Sprintf("all addresses are unavailable: %v", lastErr))
	return nil, fmt.Errorf("vless: %w", lastErr)
}

// addresses — dial order: the sticky address (the last successful one), then
// server and fallback_servers. No sticky, or the sticky failed — the list as in config.
func (v *vlessOutput) addresses() []string {
	addrs := append([]string{v.cfg.Server}, v.cfg.FallbackServers...)
	if sticky, ok := v.lastGood.Load().(string); ok && sticky != "" && sticky != addrs[0] {
		out := []string{sticky}
		for _, a := range addrs {
			if a != sticky {
				out = append(out, a)
			}
		}
		return out
	}
	return addrs
}

// dialServer — a single attempt: TCP + Reality + the VLESS header. The server's
// response is read lazily (after the connection is returned), so an attempt =
// the full handshake + the header write, fitting within dialAttemptTimeout.
func (v *vlessOutput) dialServer(ctx context.Context, server, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: dialAttemptTimeout}
	raw, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", server, err)
	}
	_ = raw.SetDeadline(time.Now().Add(dialAttemptTimeout))

	tlsConn, err := realityHandshake(ctx, raw, v.rc)
	if err != nil {
		raw.Close()
		return nil, err
	}

	conn, err := vlessRequest(tlsConn, v.cfg.UUID, addr)
	if err != nil {
		tlsConn.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return conn, nil
}

func (v *vlessOutput) setErr(msg string) {
	v.lastError.Store(msg)
	v.lastErrAt.Store(time.Now())
}

// vlessRequest sends a VLESS request (version 0, no addons, cmd=tcp) and
// reads the server's response. Returns a connection ready for transparent relay.
func vlessRequest(conn net.Conn, uuid, addr string) (net.Conn, error) {
	uid := []byte(uuid)
	if n := len(uid); n != 16 {
		// in case of a hyphenated UUID string
		parsed, err := parseUUID(uuid)
		if err != nil {
			return nil, err
		}
		uid = parsed
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("vless: address %q: %w", addr, err)
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, err
	}

	// frame: ver(0) | uuid(16) | addons_len(0) | cmd(tcp=1) | port(u16) | addr
	buf := make([]byte, 0, 22+len(host)+1)
	buf = append(buf, 0x00)
	buf = append(buf, uid...)
	buf = append(buf, 0x00) // addons length
	buf = append(buf, 0x01) // cmd = tcp
	addrBytes, err := encodeAddrVless(host, port)
	if err != nil {
		return nil, err
	}
	buf = append(buf, addrBytes...)

	if _, err := conn.Write(buf); err != nil {
		return nil, fmt.Errorf("vless: write request: %w", err)
	}

	// The server's VLESS response (ver+addons) is NOT read here: xray sends it
	// only after the first client data (relay to the target), and for the listener
	// that data appears only after the 200 CONNECT — waiting for the response
	// before returning the connection = deadlock (the server holds a ~10s
	// read-deadline and tears down the session). The response is read lazily
	// on the first Read (see vlessConn).
	return &vlessConn{Conn: conn, br: bufio.NewReader(conn), wantResp: true}, nil
}

// encodeAddrVless — the target address in vless format: ATYP(1) + addr + port(2 BE),
// where ATYP: 1=IPv4, 2=domain, 3=IPv6. Used by the vless request and
// the wss tunnel (the first frame) — the decoder is mirrored on the wstun side.
func encodeAddrVless(host string, port int) ([]byte, error) {
	buf := make([]byte, 0, 1+len(host)+2)
	buf = append(buf, byte(port>>8), byte(port))
	switch {
	case net.ParseIP(host) != nil && ip4or6(host) == 4:
		buf = append(buf, 0x01) // IPv4
		buf = append(buf, net.ParseIP(host).To4()...)
	case net.ParseIP(host) != nil && ip4or6(host) == 6:
		buf = append(buf, 0x03) // IPv6
		buf = append(buf, net.ParseIP(host).To16()...)
	default:
		if len(host) > 255 {
			return nil, fmt.Errorf("address %q: domain name is too long", host)
		}
		buf = append(buf, 0x02, byte(len(host))) // domain
		buf = append(buf, host...)
	}
	return buf, nil
}

func parseUUID(s string) ([]byte, error) {
	clean := ""
	for _, c := range s {
		if c != '-' {
			clean += string(c)
		}
	}
	if len(clean) != 32 {
		return nil, fmt.Errorf("vless: %q is not a valid UUID", s)
	}
	out := make([]byte, 16)
	if _, err := hex.Decode(out, []byte(clean)); err != nil {
		return nil, fmt.Errorf("vless: uuid: %w", err)
	}
	return out, nil
}

func parsePort(s string) (int, error) {
	port := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("vless: port %q", s)
		}
		port = port*10 + int(s[i]-'0')
	}
	if port <= 0 || port > 65535 {
		return 0, fmt.Errorf("vless: port %q is out of range", s)
	}
	return port, nil
}

func ip4or6(host string) int {
	for _, c := range host {
		if c == ':' {
			return 6
		}
	}
	return 4
}

func readFull(br *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		k, err := br.Read(buf[n:])
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// vlessConn — a connection after the VLESS handshake. The server's response
// (ver+addons) is read from the stream lazily on the first Read.
type vlessConn struct {
	net.Conn
	br       *bufio.Reader
	wantResp bool
}

func (c *vlessConn) readResp() error {
	resp := make([]byte, 2)
	if _, err := readFull(c.br, resp); err != nil {
		return fmt.Errorf("vless: read response: %w", err)
	}
	if resp[0] != 0x00 {
		return fmt.Errorf("vless: unexpected response version 0x%02x", resp[0])
	}
	if resp[1] > 0 {
		addon := make([]byte, resp[1])
		if _, err := readFull(c.br, addon); err != nil {
			return fmt.Errorf("vless: read addons: %w", err)
		}
	}
	return nil
}

func (c *vlessConn) Read(p []byte) (int, error) {
	if c.wantResp {
		if err := c.readResp(); err != nil {
			return 0, err
		}
		c.wantResp = false
	}
	return c.br.Read(p)
}

var _ router.Output = (*vlessOutput)(nil)
