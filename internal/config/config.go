// Package config implements YAML configuration for the proxy hub.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration.
type Config struct {
	Log       LogConfig        `yaml:"log"`
	Admin     AdminConfig      `yaml:"admin"`
	Listeners []ListenerConfig `yaml:"listeners"`
	Outputs   []OutputConfig   `yaml:"outputs"`
	Router    RouterConfig     `yaml:"router"`
}

// LogConfig holds logging settings.
type LogConfig struct {
	Level    string          `yaml:"level"`    // debug|info|warn|error
	File     string          `yaml:"file"`     // optional log file
	Rotation *RotationConfig `yaml:"rotation"` // nil = defaults (10MB × 5)
}

// RotationConfig configures rotation of the file log: once the file reaches
// MaxMB it is archived (gzip); at most Keep archives are stored.
type RotationConfig struct {
	MaxMB int `yaml:"max_mb"` // rotation size, MB
	Keep  int `yaml:"keep"`   // number of archives to keep
}

// AdminConfig is the built-in web admin UI.
type AdminConfig struct {
	Listen string `yaml:"listen"` // e.g. 127.0.0.1:31780
	// Token is required (at least 16 characters) when listen is not loopback; otherwise the hub refuses to start.
	// With an empty token the admin UI is available only from loopback.
	Token string `yaml:"token"`
}

// TLSConfig is the TLS termination method for the tgweb listener.
type TLSConfig struct {
	// Mode: external (TLS terminated outside, nginx/caddy), acme (built-in Let's Encrypt),
	// cert (own PEM files).
	Mode     string `yaml:"mode"`
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	CacheDir string `yaml:"cache_dir"` // autocert cache
	HTTPPort string `yaml:"http_port"` // port :80 for ACME HTTP-01 (mode: acme)
}

// ListenerConfig is an input interface (local proxy).
type ListenerConfig struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"` // http | socks5 | mtproto | tgweb
	Listen string `yaml:"listen"`

	// socks5
	Username string `yaml:"username"`
	Password string `yaml:"password"`

	// http/socks5: allow targets in private networks (127/8, 10/8, 172.16/12,
	// 192.168/16, 169.254/16, ::1, tailnet 100.64/10). Disabled by default —
	// protection against pivoting inward when running on a public server.
	AllowPrivate bool `yaml:"allow_private"`

	// mtproto: client secret (ee-... mtg format).
	Secret string `yaml:"secret"`

	// tgweb: public domain (A record pointing at the server).
	Hostname  string    `yaml:"hostname"`   // WEB-proxy domain
	WebSecret string    `yaml:"web_secret"` // WEB-proxy secret (hex, 16 bytes)
	TLS       TLSConfig `yaml:"tls"`
	Carrier   string    `yaml:"carrier"`    // v1: websocket only
	PublicDir string    `yaml:"public_dir"` // static disguise site (optional)
	MTProto   string    `yaml:"mtproto"`    // name of the mtproto listener used for relaying
}

// OutputConfig is an output plugin (external proxy).
type OutputConfig struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // direct | bearer | kerberos | vless | amneziawg | hopper

	// bearer/kerberos: upstream proxy address host:port.
	Upstream string `yaml:"upstream"`

	// kerberos: path to curl with --proxy-negotiate support.
	Curl           string        `yaml:"curl"`
	ConnectTimeout time.Duration `yaml:"connect_timeout"` // default 15s

	// bearer: token source (in priority order: command, env, file).
	TokenCommand string `yaml:"token_command"` // shell command whose output is the token
	TokenEnv     string `yaml:"token_env"`     // environment variable name
	TokenFile    string `yaml:"token_file"`    // file with the token (first line)

	// vless: alternative addresses of the same server (failover; e.g. the tailnet IP
	// when the direct address is down). Dialing goes in order: server → fallbacks,
	// sticking to the last address that succeeded.
	FallbackServers []string `yaml:"fallback_servers"`

	// Whether the plugin is in service (nil/unset = true). Decommissioned:
	// dial returns an error (listeners respond 502); active connections finish their work.
	Enabled *bool `yaml:"enabled"`

	// vless (+ reality)
	Server      string `yaml:"server"`      // server host:port
	UUID        string `yaml:"uuid"`        // uuid or a 16-byte id
	ServerName  string `yaml:"server_name"` // SNI (one of the server's serverNames)
	PublicKey   string `yaml:"public_key"`  // reality public key (base64)
	ShortID     string `yaml:"short_id"`    // reality short id (hex, up to 8 bytes)
	Fingerprint string `yaml:"fingerprint"` // tls fingerprint (chrome by default)

	// vless/reality: ClientHello splitting (evades TSPU, Russian DPI). Zero values =
	// defaults (256B/15ms) — compatibility with older configs.
	Fragment FragmentConfig `yaml:"fragment"`

	// hopper: rotation of transport fronts (FHSS-style hopping) — only for type: hopper.
	Hop HopConfig `yaml:"hop"`

	// wss: client of a WSS tunnel behind a CDN. The URL path is the token (≥32 chars):
	// wss://t1.example.com:2096/<token>
	WSSUrl string `yaml:"url"`

	// amneziawg: path to the .conf (AmneziaWG format) + tunnel parameters.
	Conf string   `yaml:"conf"`
	DNS  []string `yaml:"dns"` // DNS servers inside the tunnel
	MTU  int      `yaml:"mtu"` // default 1200
}

// FragmentConfig configures ClientHello splitting in the reality handshake
// (vless only, ignored by the other plugins). Defaults are normalized in
// newVless, the default constants live in reality.go.
type FragmentConfig struct {
	Size  int           `yaml:"size"`  // bytes per CH chunk; 0 = default (256)
	Delay time.Duration `yaml:"delay"` // pause between chunks; 0 = default (15ms)
}

// FrontConfig is a hopper front: a full plugin config plus a priority
// level. Level 0 is the most prioritized (the working carrier, rotated by
// the schedule); higher values are degradation reserves (used when every
// front on the upper levels is failing).
type FrontConfig struct {
	OutputConfig `yaml:",inline"`
	Priority     int `yaml:"priority"`
}

// HopConfig configures front rotation (type: hopper only). Fronts are full
// plugin configs (vless/amneziawg/direct/wss) terminated on our server; the
// schedule is deterministic from the secret and requires no exchange.
type HopConfig struct {
	Secret      string        `yaml:"secret"`       // schedule key (FHSS)
	Slot        time.Duration `yaml:"slot"`         // rotation period; 0 = 10m
	ProbeTarget string        `yaml:"probe_target"` // background probe target; empty = example.com:80
	Fronts      []FrontConfig `yaml:"fronts"`       // fronts in order
}

// RuleConfig is a selective routing rule.
type RuleConfig struct {
	Name string `yaml:"name"`
	// NEW form: reference to a named group (the groups: section).
	Group string `yaml:"group"`
	// OLD form (compatibility): type + file = an implicit group named after the rule.
	Type   string `yaml:"type"` // domain | cidr
	File   string `yaml:"file"` // list (one entry per line, # starts a comment)
	Output string `yaml:"output"`
	// auto_fetch for the OLD form (compatibility): source of telegram_cidr.
	AutoFetch bool `yaml:"auto_fetch"`
}

// GroupConfig is a named address group: DATA (domains/CIDR) is kept separate
// from routing. The refill source is a property of the group.
type GroupConfig struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // domain | cidr
	File string `yaml:"file"` // group contents (one entry per line, # starts a comment)
	// auto_fetch (cidr only): the telegram_cidr source — a list-building service:
	// the core CIDR is downloaded at startup + refreshed daily.
	AutoFetch bool `yaml:"auto_fetch"`
}

// RouterConfig is the selective routing engine.
type RouterConfig struct {
	Default         string        `yaml:"default"`       // output for requests that match no rule
	PollInterval    time.Duration `yaml:"poll_interval"` // rule file polling (hot reload)
	TelegramCIDRURL string        `yaml:"telegram_cidr_url"`
	Groups          []GroupConfig `yaml:"groups"`
	Rules           []RuleConfig  `yaml:"rules"`
}

// Load reads and validates the configuration.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parsing YAML: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// minAdminTokenLen is the minimum admin token length when the admin UI is reachable not only locally.
const minAdminTokenLen = 16

// IsLoopbackListen reports whether the listen address accepts connections from
// loopback only: an IP literal in 127/8 or ::1, or localhost. An empty host
// (":8080"), 0.0.0.0, ::, and any other names are not loopback.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// validateAdmin: the admin UI can edit routing lists and read logs, so outside
// loopback the hub refuses to start without a token (a 0.0.0.0 server is the typical case).
func (c *Config) validateAdmin() error {
	if c.Admin.Listen == "" || IsLoopbackListen(c.Admin.Listen) {
		return nil
	}
	if c.Admin.Token == "" {
		return fmt.Errorf("admin.listen %q is not loopback-only: set admin.token (at least %d characters) or listen on 127.0.0.1", c.Admin.Listen, minAdminTokenLen)
	}
	if len(c.Admin.Token) < minAdminTokenLen {
		return fmt.Errorf("admin.token too short: need at least %d characters while admin.listen %q is not loopback-only", minAdminTokenLen, c.Admin.Listen)
	}
	return nil
}

// Validate checks the sections for consistency.
func (c *Config) Validate() error {
	if c.Log.Rotation != nil && (c.Log.Rotation.MaxMB < 1 || c.Log.Rotation.Keep < 1) {
		return fmt.Errorf("log.rotation: max_mb and keep must be >= 1")
	}
	if err := c.validateAdmin(); err != nil {
		return err
	}
	outputNames := make(map[string]configType, len(c.Outputs))
	for i := range c.Outputs {
		o := &c.Outputs[i]
		if o.Name == "" {
			return fmt.Errorf("outputs[%d]: empty name", i)
		}
		if _, dup := outputNames[o.Name]; dup {
			return fmt.Errorf("output %q: duplicate name", o.Name)
		}
		switch o.Type {
		case "direct":
		case "bearer":
			if o.Upstream == "" {
				return fmt.Errorf("output %q (bearer): upstream not set", o.Name)
			}
		case "kerberos":
			if o.Upstream == "" {
				return fmt.Errorf("output %q (kerberos): upstream not set", o.Name)
			}
			if o.Curl == "" {
				o.Curl = "/usr/bin/curl"
			}
		case "vless":
			if o.Server == "" || o.UUID == "" || o.ServerName == "" || o.PublicKey == "" {
				return fmt.Errorf("output %q (vless): server, uuid, server_name, public_key are required", o.Name)
			}
		case "amneziawg":
			if o.Conf == "" {
				return fmt.Errorf("output %q (amneziawg): conf not set", o.Name)
			}
			if o.MTU == 0 {
				o.MTU = 1200
			}
		case "wss":
			if !strings.HasPrefix(o.WSSUrl, "wss://") && !strings.HasPrefix(o.WSSUrl, "ws://") {
				return fmt.Errorf("output %q (wss): url must start with wss://", o.Name)
			}
			if i := strings.Index(o.WSSUrl, "://"); i != -1 {
				path := o.WSSUrl[strings.Index(o.WSSUrl[i+3:], "/")+i+3:]
				if len(strings.TrimPrefix(path, "/")) < 32 {
					return fmt.Errorf("output %q (wss): url path token must be at least 32 characters", o.Name)
				}
			}
		case "hopper":
			if o.Hop.Secret == "" {
				return fmt.Errorf("output %q (hopper): hop.secret not set", o.Name)
			}
			if o.Hop.Slot != 0 && o.Hop.Slot < 10*time.Second {
				return fmt.Errorf("output %q (hopper): hop.slot %v too small (minimum 10s)", o.Name, o.Hop.Slot)
			}
			if len(o.Hop.Fronts) == 0 {
				return fmt.Errorf("output %q (hopper): at least one hop.fronts is required", o.Name)
			}
			for j, f := range o.Hop.Fronts {
				if f.Type == "hopper" {
					return fmt.Errorf("output %q (hopper): front [%d] cannot be hopper (nesting is not supported)", o.Name, j)
				}
				if f.Priority < 0 {
					return fmt.Errorf("output %q (hopper): front [%d]: priority < 0", o.Name, j)
				}
				switch f.Type {
				case "vless", "amneziawg", "direct", "wss":
				default:
					return fmt.Errorf("output %q (hopper): front [%d]: unknown type %q", o.Name, j, f.Type)
				}
			}
		default:
			return fmt.Errorf("output %q: unknown type %q", o.Name, o.Type)
		}
		if o.ConnectTimeout == 0 {
			o.ConnectTimeout = 15 * time.Second
		}
		outputNames[o.Name] = configType{kind: o.Type, idx: i}
	}
	if _, ok := outputNames[c.Router.Default]; !ok {
		return fmt.Errorf("router.default: output %q is not defined", c.Router.Default)
	}
	if c.Router.PollInterval == 0 {
		c.Router.PollInterval = 3 * time.Second
	}

	listenerNames := make(map[string]bool, len(c.Listeners))
	mtprotoNames := make(map[string]bool)
	groupNames := make(map[string]bool, len(c.Router.Groups))
	for i := range c.Listeners {
		l := &c.Listeners[i]
		if l.Name == "" || l.Listen == "" {
			return fmt.Errorf("listeners[%d]: name and listen are required", i)
		}
		if listenerNames[l.Name] {
			return fmt.Errorf("listener %q: duplicate name", l.Name)
		}
		listenerNames[l.Name] = true
		switch l.Type {
		case "http", "socks5":
		case "wstun":
			if len(l.Secret) < 32 {
				return fmt.Errorf("listener %q (wstun): secret must be a token of at least 32 characters (hex)", l.Name)
			}
		case "mtproto":
			if l.Secret == "" {
				return fmt.Errorf("listener %q (mtproto): secret not set", l.Name)
			}
			mtprotoNames[l.Name] = true
		case "tgweb":
			if l.Hostname == "" || l.WebSecret == "" {
				return fmt.Errorf("listener %q (tgweb): hostname and web_secret are required", l.Name)
			}
			if l.Carrier == "" {
				l.Carrier = "websocket"
			}
			if l.Carrier != "websocket" {
				return fmt.Errorf("listener %q (tgweb): only carrier=websocket is supported, got %q", l.Name, l.Carrier)
			}
			switch l.TLS.Mode {
			case "":
				l.TLS.Mode = "external"
			case "external":
			case "cert":
				if l.TLS.Cert == "" || l.TLS.Key == "" {
					return fmt.Errorf("listener %q (tgweb): mode=cert requires cert and key", l.Name)
				}
			case "acme":
				if l.TLS.CacheDir == "" {
					l.TLS.CacheDir = "./.acme"
				}
				if l.TLS.HTTPPort == "" {
					l.TLS.HTTPPort = ":80"
				}
			default:
				return fmt.Errorf("listener %q (tgweb): tls.mode %q must be one of external|acme|cert", l.Name, l.TLS.Mode)
			}
		default:
			return fmt.Errorf("listener %q: unknown type %q", l.Name, l.Type)
		}
	}

	for i := range c.Router.Groups {
		g := &c.Router.Groups[i]
		if g.Name == "" || g.File == "" {
			return fmt.Errorf("router.groups[%d]: name and file are required", i)
		}
		switch g.Type {
		case "cidr":
		case "domain":
			if g.AutoFetch {
				return fmt.Errorf("group %q: auto_fetch is only allowed for cidr", g.Name)
			}
		default:
			return fmt.Errorf("group %q: type %q must be one of domain|cidr", g.Name, g.Type)
		}
		if _, dup := groupNames[g.Name]; dup {
			return fmt.Errorf("group %q: duplicate name", g.Name)
		}
		groupNames[g.Name] = true
	}
	for i := range c.Router.Rules {
		r := &c.Router.Rules[i]
		if r.Name == "" {
			return fmt.Errorf("router.rules[%d]: name is required", i)
		}
		switch {
		case r.Group != "": // new form: group + plugin
			if _, ok := groupNames[r.Group]; !ok {
				return fmt.Errorf("rule %q: group %q is not defined", r.Name, r.Group)
			}
		case r.File != "": // old form: type+file = implicit group
			if r.Type != "domain" && r.Type != "cidr" {
				return fmt.Errorf("rule %q: type %q must be one of domain|cidr", r.Name, r.Type)
			}
		default:
			return fmt.Errorf("router.rules[%d] (%q): group or type+file is required", i, r.Name)
		}
		if _, ok := outputNames[r.Output]; !ok {
			return fmt.Errorf("rule %q: output %q is not defined", r.Name, r.Output)
		}
	}
	return nil
}

type configType struct {
	kind string
	idx  int
}
