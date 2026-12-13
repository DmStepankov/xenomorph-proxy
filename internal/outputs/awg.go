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

// awgOutput — выходной плагин AmneziaWG (обфусцированный WireGuard).
//
// Ключевое архитектурное решение: туннель работает в userspace через
// gVisor netstack (amneziawg-go tun/netstack) — системные tun-интерфейсы и
// маршруты НЕ создаются. Это совместимо с tailscale и любыми другими
// tun-стеками на машине (урок проекта: не совмещать tun-стеки).
//
// DNS: hostname-цели резолвятся DNS-сервером из конфига ВНУТРИ туннеля
// (netstack LookupContextHost) — poisoned локальный DNS не участвует.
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
		return nil, fmt.Errorf("conf: не задан Address в [Interface]")
	}

	var dnsAddrs []netip.Addr
	for _, d := range cfg.DNS {
		addr, err := netip.ParseAddr(d)
		if err != nil {
			return nil, fmt.Errorf("dns %q: %w", d, err)
		}
		dnsAddrs = append(dnsAddrs, addr)
	}

	// Дефолт 1200, не 1420: в тестах maintenance (02.11.2026) MTU 1420 давал
	// ~0.5 Мбит/с, 1200 — ~50 Мбит/с (обфускация + вложенный MTU провайдера).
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
		log.Warnf("conf: ключ [Interface] %q не поддержан и проигнорирован — при расхождении с сервером возможна молчаливая глухота хендшейка", k)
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
	log.Infof("туннель поднят: локальный адрес %v, dns %v, mtu %d", localAddrs, dnsAddrs, mtu)
	return out, nil
}

func (a *awgOutput) Name() string { return a.name }
func (a *awgOutput) Kind() string { return "amneziawg" }
func (a *awgOutput) Healthy() bool {
	if a.dev == nil {
		return false
	}
	// Свежий хендшейк — туннель жив, даже если отдельные цели не отвечают.
	if age, ok := a.handshakeAge(); ok && age < 3*time.Minute {
		return true
	}
	// Хендшейка нет/протух: нездоров, только если уже пытались ходить через туннель
	// (до первого коннекта хендшейк лениво не инициируется без keepalive).
	return atomic.LoadUint64(&a.dials) == 0
}

// handshakeAge — возраст последнего хендшейка по UAPI get; ok=false, если хендшейка не было.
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
		return "нет хендшейка с сервером: проверьте, что ВСЕ параметры обфускации/HeaderProtectionKey совпадают с серверными (кроме Jc/Jmin/Jmax)"
	}
	return ""
}
func (a *awgOutput) Dials() uint64  { return atomic.LoadUint64(&a.dials) }
func (a *awgOutput) Failed() uint64 { return atomic.LoadUint64(&a.failed) }

func (a *awgOutput) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// AWG-туннели v4-only (Address пиров — IPv4, сервер WG v6 не маршрутизирует):
	// v6-цели (напр. IPv6-литералы Meta-мессенджеров) отклоняем сразу, чтобы
	// клиент получал внятный отказ, а не тихий netstack-таймаут «no route».
	if host, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			atomic.AddUint64(&a.failed, 1)
			a.lastErrVal.Store(time.Now().Format("15:04:05") + " v6-цель " + addr + " недостижима (туннель v4-only)")
			a.lastErrAt.Store(time.Now())
			return nil, fmt.Errorf("awg: v6-цель %q недостижима (туннель v4-only)", addr)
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

// awgIfaceKeys — поля [Interface] .conf → ключи UAPI. Порядок сохраняется.
// kind: "" — как есть, "key" — base64→hex, "bool" — on/off/yes/no → true/false
// (UAPI amneziawg-go принимает только strconv.ParseBool).
//
// Урок amnezia-server-fix (30.10.2026): все параметры AWG v3.1 обязаны совпадать
// у клиента и сервера, кроме Jc/Jmin/Jmax. Расхождение (напр. HeaderProtectionKey
// только на сервере) даёт МОЛЧАЛИВУЮ глухоту — без ошибок и ответа. Поэтому
// поддержаны ВСЕ поля демона, а неизвестные ключи — предупреждение, не тишина.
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

// awgConf — распарсенный .conf-файл AmneziaWG (INI-формат).
type awgConf struct {
	addresses  []string          // Address (может быть несколько, с маской)
	privateKey string            // base64
	iface      map[string]string // ключ conf (lowercase) → значение, только из awgIfaceKeys
	unknown    []string          // нераспознанные ключи [Interface] (кроме служебных wg-quick)
	// peer
	peerPublicKey string // base64
	peerPreshared string // base64, опционально
	endpoint      string
	allowedIPs    []string
	keepalive     string
}

// wg-quick-ключи, не относящиеся к демону: не считаются «неизвестными».
var awgIgnoredKeys = map[string]bool{
	"dns": true, "mtu": true, "table": true, "listenport": true, "fwmark": true,
	"preup": true, "postup": true, "predown": true, "postdown": true, "saveconfig": true,
}

// parseAWGConf читает INI-конфиг AmneziaWG ([Interface] + [Peer]).
func parseAWGConf(path string) (*awgConf, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("чтение %s: %w", path, err)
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
		return nil, fmt.Errorf("conf %s: нужны PrivateKey, PublicKey, Endpoint и AllowedIPs в [Peer]", path)
	}
	return c, nil
}

// uapi собирает UAPI-строку для dev.IpcSet. Ключи UAPI — hex (не base64!).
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

// b64ToHex — ключи в .conf хранятся в base64, UAPI ожидает hex.
func b64ToHex(s string) string {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return s // не base64 — возможно, уже hex
	}
	return hex.EncodeToString(raw)
}

var _ router.Output = (*awgOutput)(nil)
