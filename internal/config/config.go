// Package config — YAML-конфигурация proxy hub.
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

// Config — корневая конфигурация.
type Config struct {
	Log       LogConfig        `yaml:"log"`
	Admin     AdminConfig      `yaml:"admin"`
	Listeners []ListenerConfig `yaml:"listeners"`
	Outputs   []OutputConfig   `yaml:"outputs"`
	Router    RouterConfig     `yaml:"router"`
}

// LogConfig — настройки логирования.
type LogConfig struct {
	Level    string          `yaml:"level"`  // debug|info|warn|error
	File     string          `yaml:"file"`   // опциональный файл лога
	Rotation *RotationConfig `yaml:"rotation"` // nil = дефолты (10МБ × 5)
}

// RotationConfig — ротация файлового лога: при достижении MaxMB файл
// архивируется (gzip), хранится не более Keep архивов.
type RotationConfig struct {
	MaxMB int `yaml:"max_mb"` // размер ротации, МБ
	Keep  int `yaml:"keep"`   // число хранимых архивов
}

// AdminConfig — встроенный веб-интерфейс управления.
type AdminConfig struct {
	Listen string `yaml:"listen"` // например 127.0.0.1:31780
	// Token обязателен (от 16 символов), если listen не loopback; иначе хаб не стартует.
	// С пустым токеном админка доступна только с loopback.
	Token string `yaml:"token"`
}

// TLSConfig — способ терминирования TLS для tgweb listener'а.
type TLSConfig struct {
	// Mode: external (TLS снаружи, nginx/caddy), acme (встроенный Let's Encrypt),
	// cert (свои PEM-файлы).
	Mode     string `yaml:"mode"`
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	CacheDir string `yaml:"cache_dir"` // кэш autocert
	HTTPPort string `yaml:"http_port"` // порт :80 для ACME HTTP-01 (mode: acme)
}

// ListenerConfig — входной интерфейс (локальный прокси).
type ListenerConfig struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"` // http | socks5 | mtproto | tgweb
	Listen string `yaml:"listen"`

	// socks5
	Username string `yaml:"username"`
	Password string `yaml:"password"`

	// http/socks5: разрешить цели в приватных сетях (127/8, 10/8, 172.16/12,
	// 192.168/16, 169.254/16, ::1, tailnet 100.64/10). По умолчанию запрещено
	// — защита от пивота внутрь при запуске на публичном сервере.
	AllowPrivate bool `yaml:"allow_private"`

	// mtproto: секрет клиента (ee-... формат mtg).
	Secret string `yaml:"secret"`

	// tgweb: публичный домен (A-запись на сервер).
	Hostname  string    `yaml:"hostname"`   // домен WEB-proxy
	WebSecret string    `yaml:"web_secret"` // WEB-proxy секрет (hex 16 байт)
	TLS       TLSConfig `yaml:"tls"`
	Carrier   string    `yaml:"carrier"`    // v1: только websocket
	PublicDir string    `yaml:"public_dir"` // статический сайт-маскировка (необязательно)
	MTProto   string    `yaml:"mtproto"`    // имя mtproto-слушателя для релея
}

// OutputConfig — выходной плагин (внешний прокси).
type OutputConfig struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // direct | bearer | kerberos | vless | amneziawg | hopper

	// bearer/kerberos: адрес upstream-прокси host:port.
	Upstream string `yaml:"upstream"`

	// kerberos: путь к curl с поддержкой --proxy-negotiate.
	Curl           string        `yaml:"curl"`
	ConnectTimeout time.Duration `yaml:"connect_timeout"` // дефолт 15s

	// bearer: источник токена (в порядке приоритета: command, env, file).
	TokenCommand string `yaml:"token_command"` // shell-команда, вывод — токен
	TokenEnv     string `yaml:"token_env"`     // имя переменной окружения
	TokenFile    string `yaml:"token_file"`    // файл с токеном (первая строка)

	// vless: альтернативные адреса того же сервера (фейловер; напр. tailnet-IP
	// при мёртвом прямом). Дозвон идёт по порядку: server → fallback'и, с
	// прилипанием к последнему удачному адресу.
	FallbackServers []string `yaml:"fallback_servers"`

	// Введён ли плагин в эксплуатацию (nil/не задано = true). Выведенный:
	// dial возвращает ошибку (слушатели отвечают 502), активные дорабатывают.
	Enabled *bool `yaml:"enabled"`

	// vless (+ reality)
	Server      string `yaml:"server"`      // host:port сервера
	UUID        string `yaml:"uuid"`        // uuid или 16-байтовый id
	ServerName  string `yaml:"server_name"` // SNI (один из serverNames сервера)
	PublicKey   string `yaml:"public_key"`  // reality public key (base64)
	ShortID     string `yaml:"short_id"`    // reality short id (hex, до 8 байт)
	Fingerprint string `yaml:"fingerprint"` // tls-отпечаток (chrome по умолчанию)

	// vless/reality: дробление ClientHello (обход ТСПУ). Нулевые значения =
	// дефолты (256B/15ms) — совместимость со старыми конфигами.
	Fragment FragmentConfig `yaml:"fragment"`

	// hopper: ротация транспортных фронтов (ППРЧ) — только для type: hopper.
	Hop HopConfig `yaml:"hop"`

	// wss: клиент WSS-туннеля за CDN. Путь в URL = токен (≥32 символа):
	// wss://t1.example.com:2096/<токен>
	WSSUrl string `yaml:"url"`

	// amneziawg: путь к .conf (формат AmneziaWG) + параметры туннеля.
	Conf string   `yaml:"conf"`
	DNS  []string `yaml:"dns"` // DNS-серверы внутри туннеля
	MTU  int      `yaml:"mtu"` // дефолт 1200
}

// FragmentConfig — параметры дробления ClientHello в reality-рукопожатии
// (только vless, остальными плагинами игнорируется). Нормализация дефолтов —
// в newVless, константы дефолтов — в reality.go.
type FragmentConfig struct {
	Size  int           `yaml:"size"`  // байт на кусок CH; 0 = дефолт (256)
	Delay time.Duration `yaml:"delay"` // пауза между кусками; 0 = дефолт (15ms)
}

// FrontConfig — фронт хоппера: полноценный конфиг плагина + приоритетный
// уровень. Уровень 0 = самый приоритетный (рабочая несущая, вращается
// расписанием); большие значения = деградационные запасы (используются,
// когда все фронты верхних уровней в ошибках).
type FrontConfig struct {
	OutputConfig `yaml:",inline"`
	Priority     int `yaml:"priority"`
}

// HopConfig — параметры ротации фронтов (только type: hopper). Фронты —
// полноценные конфиги плагинов (vless/amneziawg/direct/wss), терминируются на
// нашем сервере; расписание детерминировано секретом и не требует обмена.
type HopConfig struct {
	Secret      string        `yaml:"secret"`       // ключ расписания (ППРЧ)
	Slot        time.Duration `yaml:"slot"`         // период ротации; 0 = 10m
	ProbeTarget string        `yaml:"probe_target"` // цель фоновой пробы; пусто = example.com:80
	Fronts      []FrontConfig `yaml:"fronts"`       // фронты по порядку
}

// RuleConfig — правило селективной маршрутизации.
type RuleConfig struct {
	Name string `yaml:"name"`
	// НОВАЯ форма: ссылка на именованную группу (секция groups:).
	Group string `yaml:"group"`
	// СТАРАЯ форма (совместимость): type + file = неявная группа с именем правила.
	Type   string `yaml:"type"` // domain | cidr
	File   string `yaml:"file"` // список (одна запись в строке, # — комментарий)
	Output string `yaml:"output"`
	// auto_fetch у СТАРОЙ формы (совместимость): источник telegram_cidr.
	AutoFetch bool `yaml:"auto_fetch"`
}

// GroupConfig — именованная адресная группа: ДАННЫЕ (домены/CIDR) отдельно
// от маршрутизации. Источник пополнения — свойство группы.
type GroupConfig struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"` // domain | cidr
	File string `yaml:"file"` // состав группы (одна запись в строке, # — комментарий)
	// auto_fetch (только cidr): источник telegram_cidr — сервис формирования
	// списка: загрузка core CIDR на старте + ежедневное обновление.
	AutoFetch bool `yaml:"auto_fetch"`
}

// RouterConfig — роутер селективной маршрутизации.
type RouterConfig struct {
	Default         string        `yaml:"default"`       // output для ненашедших правило
	PollInterval    time.Duration `yaml:"poll_interval"` // опрос файлов правил (hot reload)
	TelegramCIDRURL string        `yaml:"telegram_cidr_url"`
	Groups          []GroupConfig `yaml:"groups"`
	Rules           []RuleConfig  `yaml:"rules"`
}

// Load читает и валидирует конфигурацию.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("чтение конфига: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("разбор YAML: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// minAdminTokenLen — минимальная длина токена админки, когда она доступна не только локально.
const minAdminTokenLen = 16

// IsLoopbackListen сообщает, что адрес listen принимает соединения только с
// loopback: IP-литерал 127/8 или ::1, либо localhost. Пустой хост (":8080"),
// 0.0.0.0, :: и любые другие имена — не loopback.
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

// validateAdmin: админка умеет править списки маршрутизации и читать логи, поэтому
// вне loopback без токена хаб отказывается стартовать (сервер с 0.0.0.0 — типичный случай).
func (c *Config) validateAdmin() error {
	if c.Admin.Listen == "" || IsLoopbackListen(c.Admin.Listen) {
		return nil
	}
	if c.Admin.Token == "" {
		return fmt.Errorf("admin.listen %q доступен не только локально: задайте admin.token (от %d символов) или слушайте 127.0.0.1", c.Admin.Listen, minAdminTokenLen)
	}
	if len(c.Admin.Token) < minAdminTokenLen {
		return fmt.Errorf("admin.token слишком короткий: нужно от %d символов, пока admin.listen %q доступен не только локально", minAdminTokenLen, c.Admin.Listen)
	}
	return nil
}

// Validate проверяет согласованность секций.
func (c *Config) Validate() error {
	if c.Log.Rotation != nil && (c.Log.Rotation.MaxMB < 1 || c.Log.Rotation.Keep < 1) {
		return fmt.Errorf("log.rotation: max_mb и keep должны быть ≥ 1")
	}
	if err := c.validateAdmin(); err != nil {
		return err
	}
	outputNames := make(map[string]configType, len(c.Outputs))
	for i := range c.Outputs {
		o := &c.Outputs[i]
		if o.Name == "" {
			return fmt.Errorf("outputs[%d]: пустое имя", i)
		}
		if _, dup := outputNames[o.Name]; dup {
			return fmt.Errorf("output %q: имя дублируется", o.Name)
		}
		switch o.Type {
		case "direct":
		case "bearer":
			if o.Upstream == "" {
				return fmt.Errorf("output %q (bearer): не задан upstream", o.Name)
			}
		case "kerberos":
			if o.Upstream == "" {
				return fmt.Errorf("output %q (kerberos): не задан upstream", o.Name)
			}
			if o.Curl == "" {
				o.Curl = "/usr/bin/curl"
			}
		case "vless":
			if o.Server == "" || o.UUID == "" || o.ServerName == "" || o.PublicKey == "" {
				return fmt.Errorf("output %q (vless): нужны server, uuid, server_name, public_key", o.Name)
			}
		case "amneziawg":
			if o.Conf == "" {
				return fmt.Errorf("output %q (amneziawg): не задан conf", o.Name)
			}
			if o.MTU == 0 {
				o.MTU = 1200
			}
		case "wss":
			if !strings.HasPrefix(o.WSSUrl, "wss://") && !strings.HasPrefix(o.WSSUrl, "ws://") {
				return fmt.Errorf("output %q (wss): url должен начинаться с wss://", o.Name)
			}
			if i := strings.Index(o.WSSUrl, "://"); i != -1 {
				path := o.WSSUrl[strings.Index(o.WSSUrl[i+3:], "/")+i+3:]
				if len(strings.TrimPrefix(path, "/")) < 32 {
					return fmt.Errorf("output %q (wss): токен в пути url — минимум 32 символа", o.Name)
				}
			}
		case "hopper":
			if o.Hop.Secret == "" {
				return fmt.Errorf("output %q (hopper): не задан hop.secret", o.Name)
			}
			if o.Hop.Slot != 0 && o.Hop.Slot < 10*time.Second {
				return fmt.Errorf("output %q (hopper): hop.slot %v слишком мал (минимум 10s)", o.Name, o.Hop.Slot)
			}
			if len(o.Hop.Fronts) == 0 {
				return fmt.Errorf("output %q (hopper): нужен хотя бы один hop.fronts", o.Name)
			}
			for j, f := range o.Hop.Fronts {
				if f.Type == "hopper" {
					return fmt.Errorf("output %q (hopper): фронт [%d] не может быть hopper (вложение не поддерживается)", o.Name, j)
				}
				if f.Priority < 0 {
					return fmt.Errorf("output %q (hopper): фронт [%d]: priority < 0", o.Name, j)
				}
				switch f.Type {
				case "vless", "amneziawg", "direct", "wss":
				default:
					return fmt.Errorf("output %q (hopper): фронт [%d]: неизвестный тип %q", o.Name, j, f.Type)
				}
			}
		default:
			return fmt.Errorf("output %q: неизвестный тип %q", o.Name, o.Type)
		}
		if o.ConnectTimeout == 0 {
			o.ConnectTimeout = 15 * time.Second
		}
		outputNames[o.Name] = configType{kind: o.Type, idx: i}
	}
	if _, ok := outputNames[c.Router.Default]; !ok {
		return fmt.Errorf("router.default: output %q не определён", c.Router.Default)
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
			return fmt.Errorf("listeners[%d]: нужны name и listen", i)
		}
		if listenerNames[l.Name] {
			return fmt.Errorf("listener %q: имя дублируется", l.Name)
		}
		listenerNames[l.Name] = true
		switch l.Type {
		case "http", "socks5":
		case "wstun":
			if len(l.Secret) < 32 {
				return fmt.Errorf("listener %q (wstun): secret — токен минимум 32 символа (hex)", l.Name)
			}
		case "mtproto":
			if l.Secret == "" {
				return fmt.Errorf("listener %q (mtproto): не задан secret", l.Name)
			}
			mtprotoNames[l.Name] = true
		case "tgweb":
			if l.Hostname == "" || l.WebSecret == "" {
				return fmt.Errorf("listener %q (tgweb): нужны hostname и web_secret", l.Name)
			}
			if l.Carrier == "" {
				l.Carrier = "websocket"
			}
			if l.Carrier != "websocket" {
				return fmt.Errorf("listener %q (tgweb): поддерживается carrier=websocket, задан %q", l.Name, l.Carrier)
			}
			switch l.TLS.Mode {
			case "":
				l.TLS.Mode = "external"
			case "external":
			case "cert":
				if l.TLS.Cert == "" || l.TLS.Key == "" {
					return fmt.Errorf("listener %q (tgweb): mode=cert требует cert и key", l.Name)
				}
			case "acme":
				if l.TLS.CacheDir == "" {
					l.TLS.CacheDir = "./.acme"
				}
				if l.TLS.HTTPPort == "" {
					l.TLS.HTTPPort = ":80"
				}
			default:
				return fmt.Errorf("listener %q (tgweb): tls.mode %q не из external|acme|cert", l.Name, l.TLS.Mode)
			}
		default:
			return fmt.Errorf("listener %q: неизвестный тип %q", l.Name, l.Type)
		}
	}

	for i := range c.Router.Groups {
		g := &c.Router.Groups[i]
		if g.Name == "" || g.File == "" {
			return fmt.Errorf("router.groups[%d]: нужны name и file", i)
		}
		switch g.Type {
		case "cidr":
		case "domain":
			if g.AutoFetch {
				return fmt.Errorf("group %q: auto_fetch допустим только для cidr", g.Name)
			}
		default:
			return fmt.Errorf("group %q: тип %q не из domain|cidr", g.Name, g.Type)
		}
		if _, dup := groupNames[g.Name]; dup {
			return fmt.Errorf("group %q: имя дублируется", g.Name)
		}
		groupNames[g.Name] = true
	}
	for i := range c.Router.Rules {
		r := &c.Router.Rules[i]
		if r.Name == "" {
			return fmt.Errorf("router.rules[%d]: нужен name", i)
		}
		switch {
		case r.Group != "": // новая форма: группа + плагин
			if _, ok := groupNames[r.Group]; !ok {
				return fmt.Errorf("rule %q: группа %q не определена", r.Name, r.Group)
			}
		case r.File != "": // старая форма: type+file = неявная группа
			if r.Type != "domain" && r.Type != "cidr" {
				return fmt.Errorf("rule %q: тип %q не из domain|cidr", r.Name, r.Type)
			}
		default:
			return fmt.Errorf("router.rules[%d] (%q): нужна group или type+file", i, r.Name)
		}
		if _, ok := outputNames[r.Output]; !ok {
			return fmt.Errorf("rule %q: output %q не определён", r.Name, r.Output)
		}
	}
	return nil
}

type configType struct {
	kind string
	idx  int
}
