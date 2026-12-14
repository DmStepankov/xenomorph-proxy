package outputs

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgnetstack "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"

	"proxyhub/internal/config"
	"proxyhub/internal/logx"
	"proxyhub/internal/router"
)

// awgOutput — the AmneziaWG output plugin (obfuscated WireGuard).
//
// Key architectural decision: the tunnel runs in userspace via the
// gVisor netstack (amneziawg-go tun/netstack) — NO system tun interfaces
// or routes are created. This is compatible with tailscale and any other
// tun stack on the machine (project lesson: do not mix tun stacks).
//
// DNS: hostname targets are resolved by the DNS server from the config
// INSIDE the tunnel (netstack LookupContextHost) — poisoned local DNS
// is never involved.
type awgOutput struct {
	name string
	dev  *awgdevice.Device
	tnet *awgnetstack.Net
	log  *logx.Logger
	stats
	started    time.Time
	lastErrVal atomic.Value // string
	lastErrAt  atomic.Value // time.Time
}

func newAmneziaWG(cfg config.OutputConfig, log *logx.Logger) (*awgOutput, error) {
	conf, err := parseAWGConf(cfg.Conf)
	if err != nil {
		return nil, err
	}

	var localAddrs []netip.Addr
	for _, a := range conf.addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return nil, fmt.Errorf("conf: Address %q: %w", a, err)
		}
		localAddrs = append(localAddrs, p.Addr())
	}
	if len(localAddrs) == 0 {
		return nil, fmt.Errorf("conf: Address is not set in [Interface]")
	}

	var dnsAddrs []netip.Addr
	for _, d := range cfg.DNS {
		addr, err := netip.ParseAddr(d)
		if err != nil {
			return nil, fmt.Errorf("dns %q: %w", d, err)
		}
		dnsAddrs = append(dnsAddrs, addr)
	}

	// Default 1200, not 1420: in the maintenance tests (02.11.2026) MTU 1420
	// gave ~0.5 Mbit/s while 1200 gave ~50 Mbit/s (obfuscation + the nested
	// MTU of the provider).
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1200
	}

	tunDev, tnet, err := awgnetstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("netstack: %w", err)
	}
	dev := awgdevice.NewDevice(tunDev, awgconn.NewDefaultBind(), awgdevice.NewLogger(awgdevice.LogLevelError, "awg"))

	for _, k := range conf.unknown {
		log.Warnf("conf: [Interface] key %q is not supported and ignored — if it differs from the server, the handshake may fail silently", k)
	}
	uapi := conf.uapi()
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("up: %w", err)
	}

	out := &awgOutput{name: cfg.Name, dev: dev, tnet: tnet, log: log, started: time.Now()}
	log.Infof("tunnel is up: local address %v, dns %v, mtu %d", localAddrs, dnsAddrs, mtu)
	return out, nil
}

func (a *awgOutput) Name() string { return a.name }
func (a *awgOutput) Kind() string { return "amneziawg" }
func (a *awgOutput) Healthy() bool {
	if a.dev == nil {
		return false
	}
	// A fresh handshake means the tunnel is alive, even if individual targets don't respond.
	if age, ok := a.handshakeAge(); ok && age < 3*time.Minute {
		return true
	}
	// No handshake, or a stale one: unhealthy only if traffic was already attempted
	// through the tunnel (before the first connection the handshake is not initiated
	// lazily without keepalive).
	return atomic.LoadUint64(&a.dials) == 0
}

// handshakeAge — age of the last handshake per UAPI get; ok=false if there was no handshake.
func (a *awgOutput) handshakeAge() (time.Duration, bool) {
	dump, err := a.dev.IpcGet()
	if err != nil {
		return 0, false
	}
	var secs int64
	for _, line := range strings.Split(dump, "\n") {
		if v, found := strings.CutPrefix(line, "last_handshake_time_sec="); found {
			n, _ := strconv.ParseInt(v, 10, 64)
			if n > secs {
				secs = n
			}
		}
	}
	if secs == 0 {
		return 0, false
	}
	return time.Since(time.Unix(secs, 0)), true
}
func (a *awgOutput) lastErr() string {
	if v, ok := a.lastErrVal.Load().(string); ok {
		return v
	}
	return ""
}
func (a *awgOutput) lastErrTime() time.Time {
	if t, ok := a.lastErrAt.Load().(time.Time); ok {
		return t
	}
	return time.Time{}
}
func (a *awgOutput) LastError() string {
	if e := a.lastErr(); e != "" {
		return e
	}
	if _, ok := a.handshakeAge(); !ok && atomic.LoadUint64(&a.dials) > 0 {
		return "no handshake from the server: make sure ALL obfuscation/HeaderProtectionKey parameters match the server side (except Jc/Jmin/Jmax)"
	}
	return ""
}
func (a *awgOutput) Dials() uint64  { return atomic.LoadUint64(&a.dials) }
func (a *awgOutput) Failed() uint64 { return atomic.LoadUint64(&a.failed) }

func (a *awgOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// AWG tunnels are v4-only (peer Addresses are IPv4, the WG server does not
	// route v6): v6 targets (e.g. IPv6 literals of Meta messengers) are rejected
	// right away so the client gets a clear refusal instead of a silent
	// netstack "no route" timeout.
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			atomic.AddUint64(&a.failed, 1)
			a.lastErrVal.Store(time.Now().Format("15:04:05") + " v6 target " + addr + " is unreachable (tunnel is v4-only)")
			a.lastErrAt.Store(time.Now())
			return nil, fmt.Errorf("awg: v6 target %q is unreachable (tunnel is v4-only)", addr)
		}
	}
	atomic.AddUint64(&a.dials, 1)
	conn, err := a.tnet.DialContext(ctx, network, addr)
	if err != nil {
		atomic.AddUint64(&a.failed, 1)
		a.lastErrVal.Store(time.Now().Format("15:04:05") + " " + err.Error())
		a.lastErrAt.Store(time.Now())
		return nil, err
	}
	return conn, nil
}

// awgIfaceKeys — [Interface] .conf fields → UAPI keys. Order is preserved.
// kind: "" — as-is, "key" — base64→hex, "bool" — on/off/yes/no → true/false
// (the amneziawg-go UAPI only accepts strconv.ParseBool).
//
// Lesson from amnezia-server-fix (30.10.2026): all AWG v3.1 parameters must
// match on the client and the server, except Jc/Jmin/Jmax. A mismatch (e.g.
// HeaderProtectionKey only on the server) yields SILENT DEAFNESS — drops
// without response, no errors. Hence ALL daemon fields are supported, and
// unknown keys produce a warning, not silence.
var awgIfaceKeys = []struct{ conf, uapi, kind string }{
	{"jc", "jc", ""}, {"jmin", "jmin", ""}, {"jmax", "jmax", ""},
	{"s1", "s1", ""}, {"s2", "s2", ""}, {"s3", "s3", ""}, {"s4", "s4", ""},
	{"h1", "h1", ""}, {"h2", "h2", ""}, {"h3", "h3", ""}, {"h4", "h4", ""},
	{"i1", "i1", ""}, {"i2", "i2", ""}, {"i3", "i3", ""}, {"i4", "i4", ""}, {"i5", "i5", ""},
	{"headerprotectionkey", "header_protection_key", "key"},
	{"contentpaddingaddition", "content_padding_addition", ""},
	{"rekeyaftertime", "rekey_after_time", ""},
	{"rekeytimeout", "rekey_timeout", ""},
	{"rejectaftertime", "reject_after_time", ""},
	{"keepalivetimeout", "keepalive_timeout", ""},
	{"maxhandshakeattempts", "max_handshake_attempts", ""},
	{"randomtrailers", "random_trailers", "bool"},
	{"disablecookies", "disable_cookies", "bool"},
}

// awgConf — a parsed AmneziaWG .conf file (INI format).
type awgConf struct {
	addresses  []string          // Address (may be several, with a mask)
	privateKey string            // base64
	iface      map[string]string // conf key (lowercase) → value, only from awgIfaceKeys
	unknown    []string          // unrecognized [Interface] keys (except wg-quick service keys)
	// peer
	peerPublicKey string // base64
	peerPreshared string // base64, optional
	endpoint      string
	allowedIPs    []string
	keepalive     string
}

// wg-quick keys unrelated to the daemon: not counted as "unknown".
var awgIgnoredKeys = map[string]bool{
	"dns": true, "mtu": true, "table": true, "listenport": true, "fwmark": true,
	"preup": true, "postup": true, "predown": true, "postdown": true, "saveconfig": true,
}

// parseAWGConf reads an AmneziaWG INI config ([Interface] + [Peer]).
func parseAWGConf(path string) (*awgConf, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	c := &awgConf{iface: map[string]string{}}
	known := map[string]bool{}
	for _, k := range awgIfaceKeys {
		known[k.conf] = true
	}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch section {
		case "interface":
			switch {
			case key == "address":
				for _, p := range strings.Split(val, ",") {
					if p = strings.TrimSpace(p); p != "" {
						c.addresses = append(c.addresses, p)
					}
				}
			case key == "privatekey":
				c.privateKey = val
			case known[key]:
				c.iface[key] = val
			case !awgIgnoredKeys[key]:
				c.unknown = append(c.unknown, key)
			}
		case "peer":
			switch key {
			case "publickey":
				c.peerPublicKey = val
			case "presharedkey":
				c.peerPreshared = val
			case "endpoint":
				c.endpoint = val
			case "allowedips":
				for _, p := range strings.Split(val, ",") {
					if p = strings.TrimSpace(p); p != "" {
						c.allowedIPs = append(c.allowedIPs, p)
					}
				}
			case "persistentkeepalive":
				c.keepalive = val
			}
		}
	}
	if c.privateKey == "" || c.peerPublicKey == "" || c.endpoint == "" || len(c.allowedIPs) == 0 {
		return nil, fmt.Errorf("conf %s: PrivateKey, PublicKey, Endpoint and AllowedIPs are required in [Peer]", path)
	}
	return c, nil
}

// uapi builds the UAPI string for dev.IpcSet. UAPI keys are hex (not base64!).
func (c *awgConf) uapi() string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", b64ToHex(c.privateKey))
	for _, k := range awgIfaceKeys {
		val := c.iface[k.conf]
		if val == "" {
			continue
		}
		switch k.kind {
		case "key":
			val = b64ToHex(val)
		case "bool":
			switch strings.ToLower(val) {
			case "on", "yes", "true", "1":
				val = "true"
			default:
				val = "false"
			}
		}
		fmt.Fprintf(&b, "%s=%s\n", k.uapi, val)
	}
	fmt.Fprintf(&b, "public_key=%s\n", b64ToHex(c.peerPublicKey))
	if c.peerPreshared != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", b64ToHex(c.peerPreshared))
	}
	fmt.Fprintf(&b, "endpoint=%s\n", c.endpoint)
	for _, p := range c.allowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	if c.keepalive != "" {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", c.keepalive)
	}
	return b.String()
}

// b64ToHex — .conf keys are stored in base64, the UAPI expects hex.
func b64ToHex(s string) string {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return s // not base64 — possibly already hex
	}
	return hex.EncodeToString(raw)
}

var _ router.Output = (*awgOutput)(nil)
