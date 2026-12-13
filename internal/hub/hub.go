// Package hub — сборка и жизненный цикл: конфиг → outputs → router → listeners
// → admin. Отслеживает файлы правил и выполняет hot-reload без перезапуска.
package hub

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proxyhub/internal/config"
	"proxyhub/internal/listeners"
	"proxyhub/internal/logx"
	"proxyhub/internal/outputs"
	"proxyhub/internal/router"

	"fyne.io/systray"
	"gopkg.in/yaml.v3"
)

// declaredTelegramCIDRs — минимальный набор подсетей, заявленных Telegram
// (классические DC + подсеть AGH + новые DC 194.221.250.0/24, которых долго
// не было в официальном cidr.txt). Проверка покрытия: если заявленная
// подсеть не покрыта ни одним CIDR-правилом — предупреждение в лог/трей.
// Официальный список регулярно отстаёт от фактической инфраструктуры ТГ.
var declaredTelegramCIDRs = []string{
	"149.154.160.0/20", // DC1–DC4 (v4 целиком)
	"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22",
	"95.161.64.0/20",                                                // AGH
	"194.221.250.0/24",                                              // новые DC (2025+)
	"2001:67c:4e8::/48", "2001:b28:f23d::/48", "2001:b28:f23f::/48", // v6
}

// Hub — работающий экземпляр прокси-хаба.
type Hub struct {
	cfg       *config.Config
	cfgPath   string
	root      *logx.Root
	router    *router.Router
	outputs   map[string]router.Output
	listeners []listeners.Listener
	byName    map[string]listeners.Listener

	ruleFiles map[string]bool // файлы правил для наблюдения
	adminSrv  *Admin
	tgGaps    atomic.Value // []string — заявленные TG-подсети, не покрытые списком

	trayMux     sync.Mutex
	trayPlugins map[string]*systray.MenuItem // тумблеры трея (имя → пункт)
}

// New разбирает конфиг и собирает все компоненты (без запуска).
func New(cfgPath string) (*Hub, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	var logOpts []logx.Rotation
	if cfg.Log.Rotation != nil {
		logOpts = append(logOpts, logx.Rotation{MaxMB: cfg.Log.Rotation.MaxMB, Keep: cfg.Log.Rotation.Keep})
	}
	root, err := logx.New(cfg.Log.Level, cfg.Log.File, logOpts...)
	if err != nil {
		return nil, err
	}
	root.Named("hub").Infof("xenomorph-proxy v.%s стартует, конфиг: %s", version, cfgPath)

	h := &Hub{
		cfg:       cfg,
		cfgPath:   cfgPath,
		root:      root,
		ruleFiles: make(map[string]bool),
		byName:    make(map[string]listeners.Listener),
	}

	// выходные плагины
	h.outputs, err = outputs.Build(cfg.Outputs, root)
	if err != nil {
		return nil, err
	}
	def, ok := h.outputs[cfg.Router.Default]
	if !ok {
		return nil, fmt.Errorf("router.default: output %q не определён", cfg.Router.Default)
	}

	h.router = router.New(def)
	if err := h.reloadRules(); err != nil {
		return nil, err
	}

	// слушатели: mtproto собираем первыми (tgweb ссылается на них по имени)
	var tgWebs []config.ListenerConfig
	for i := range cfg.Listeners {
		lc := cfg.Listeners[i]
		switch lc.Type {
		case "http":
			h.addListener(listeners.NewHTTP(lc, h.router, root))
		case "socks5":
			h.addListener(listeners.NewSocks5(lc, h.router, root))
		case "mtproto":
			l, err := listeners.NewMTProto(lc, h.router, root)
			if err != nil {
				return nil, err
			}
			h.addListener(l)
		case "tgweb":
			tgWebs = append(tgWebs, lc)
		case "wstun":
			h.addListener(listeners.NewWSTun(lc, h.router, root))
		}
	}
	for _, lc := range tgWebs {
		ref := func() listeners.Listener {
			if target, ok := h.byName[lc.MTProto]; ok && target.Kind() == "mtproto" {
				return target
			}
			// mtproto не найден — релей работать не будет
			h.root.Named("tgweb."+lc.Name).Errorf("mtproto-слушатель %q не найден", lc.MTProto)
			return nil
		}
		l, err := listeners.NewTGWeb(lc, root, ref)
		if err != nil {
			return nil, err
		}
		h.addListener(l)
	}

	h.adminSrv = NewAdmin(h)
	return h, nil
}

func (h *Hub) addListener(l listeners.Listener) {
	h.listeners = append(h.listeners, l)
	h.byName[l.Name()] = l
}

// Log — корневой логгер (для админки).
func (h *Hub) Log() *logx.Root { return h.root }

// TraySupported — есть ли на этой платформе/сессии системная панель.
func (h *Hub) TraySupported() bool { return traySupported() }

// Config — текущий конфиг.
func (h *Hub) Config() *config.Config { return h.cfg }

// Router — роутер.
func (h *Hub) Router() *router.Router { return h.router }

// Outputs — выходные плагины.
func (h *Hub) Outputs() map[string]router.Output { return h.outputs }

// Listeners — слушатели.
func (h *Hub) Listeners() []listeners.Listener { return h.listeners }

// SetOutputEnabled — тумблер «в эксплуатации» (UI/трей): состояние — в
// config.yaml; выведенный плагин = 502 его группам. Идемпотентен.
func (h *Hub) SetOutputEnabled(name string, on bool) error {
	out, ok := h.outputs[name]
	if !ok {
		return fmt.Errorf("output %q не найден", name)
	}
	if eo, ok := out.(*outputs.EnabledOutput); ok {
		if eo.Enabled() == on {
			return nil // no-op: тумблер уже в этом состоянии
		}
		eo.SetEnabled(on)
	}
	for i := range h.cfg.Outputs {
		if h.cfg.Outputs[i].Name == name {
			b := on
			h.cfg.Outputs[i].Enabled = &b
			break
		}
	}
	if err := h.saveConfigYaml(); err != nil {
		return err
	}
	if on {
		h.root.Named("out." + name).Infof("плагин введён в эксплуатацию")
	} else {
		h.root.Named("out." + name).Infof("плагин выведен из эксплуатации (его группы — 502)")
	}
	return nil
}

// IsOutputEnabled — состояние тумблера (UI/трей).
func (h *Hub) IsOutputEnabled(name string) bool {
	out, ok := h.outputs[name]
	if !ok {
		return false
	}
	if eo, ok := out.(*outputs.EnabledOutput); ok {
		return eo.Enabled()
	}
	return true
}

// UpdateRuleOutput — переназначение «правило/группа → плагин» в рантайме:
// атомарная пересборка таблицы, состояние — в config.yaml.
func (h *Hub) UpdateRuleOutput(name, output string) error {
	if _, ok := h.outputs[output]; !ok {
		return fmt.Errorf("output %q не определён", output)
	}
	found := false
	for i := range h.cfg.Router.Rules {
		if h.cfg.Router.Rules[i].Name == name {
			h.cfg.Router.Rules[i].Output = output
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("правило %q не найдено", name)
	}
	if err := h.saveConfigYaml(); err != nil {
		return err
	}
	return h.reloadRules()
}

// UpdateDefaultOutput — смена default-выхода в рантайме (UI dropdown).
func (h *Hub) UpdateDefaultOutput(output string) error {
	if _, ok := h.outputs[output]; !ok {
		return fmt.Errorf("output %q не определён", output)
	}
	h.cfg.Router.Default = output
	if err := h.saveConfigYaml(); err != nil {
		return err
	}
	return h.reloadRules()
}

// SaveRuleFile атомарно записывает файл списка (правила/группы) и
// перезагружает правила. Работает и для старой формы правила (file в правиле),
// и для новой (файл группы).
func (h *Hub) SaveRuleFile(name, content string) error {
	target := ""
	for i := range h.cfg.Router.Rules {
		if h.cfg.Router.Rules[i].Name == name {
			target = h.cfg.Router.Rules[i].File
			break
		}
	}
	if target == "" {
		for i := range h.cfg.Router.Groups {
			if h.cfg.Router.Groups[i].Name == name {
				target = h.cfg.Router.Groups[i].File
				break
			}
		}
	}
	if target == "" {
		return fmt.Errorf("правило/группа %q не найдены", name)
	}
	path := h.resolvePath(target)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return h.reloadRules()
}

// ReloadRules перечитывает файлы правил (кнопка в интерфейсе).
func (h *Hub) ReloadRules() error { return h.reloadRules() }

// ReloadOutput пересоздаёт плагин из его конфига (кнопка ↻ в UI/трее):
// валидация построением, атомарная подмена в карте, перелинковка правил.
// Старые соединения дорабатывают, новые идут через новый плагин.
func (h *Hub) ReloadOutput(name string) error {
	for i := range h.cfg.Outputs {
		if h.cfg.Outputs[i].Name != name {
			continue
		}
		out, err := outputs.BuildOne(h.cfg.Outputs[i], h.root)
		if err != nil {
			return err
		}
		h.outputs[name] = out
		if err := h.reloadRules(); err != nil {
			return err
		}
		h.root.Named("out." + name).Infof("плагин перезапущен")
		return nil
	}
	return fmt.Errorf("output %q не найден", name)
}

// OutputYAML возвращает текущий конфиг плагина как YAML (редактор в UI).
func (h *Hub) OutputYAML(name string) (string, error) {
	for i := range h.cfg.Outputs {
		if h.cfg.Outputs[i].Name == name {
			data, err := yaml.Marshal(h.cfg.Outputs[i])
			return string(data), err
		}
	}
	return "", fmt.Errorf("output %q не найден", name)
}

// UpdateOutput применяет YAML-фрагмент конфига плагина: валидация построением,
// обновление конфига, сохранение config.yaml (комментарии файла теряются),
// пересоздание плагина.
func (h *Hub) UpdateOutput(name string, fragment []byte) error {
	var oc config.OutputConfig
	if err := yaml.Unmarshal(fragment, &oc); err != nil {
		return fmt.Errorf("yaml: %w", err)
	}
	oc.Name = name
	if _, err := outputs.BuildOne(oc, h.root); err != nil {
		return err
	}
	for i := range h.cfg.Outputs {
		if h.cfg.Outputs[i].Name == name {
			h.cfg.Outputs[i] = oc
			break
		}
	}
	if err := h.saveConfigYaml(); err != nil {
		return err
	}
	return h.ReloadOutput(name)
}

// saveConfigYaml перезаписывает config.yaml текущим конфигом (комментарии
// исходного файла теряются).
func (h *Hub) saveConfigYaml() error {
	data, err := yaml.Marshal(h.cfg)
	if err != nil {
		return err
	}
	tmp := h.cfgPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.cfgPath)
}

// RestartService — graceful остановка с кодом 0: супервизор
// (systemd Restart=always / launchd KeepAlive) поднимет процесс заново.
// Без супервизора процесс просто завершается.
func (h *Hub) RestartService() {
	h.root.Named("hub").Infof("перезапуск сервиса по запросу из админки")
	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
}

// resolvePath — путь файла правила относительно конфига.
func (h *Hub) resolvePath(file string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(filepath.Dir(h.cfgPath), file)
}

// readRuleFile — чтение файла правила.
func (h *Hub) readRuleFile(file string) (string, error) {
	data, err := os.ReadFile(h.resolvePath(file))
	return string(data), err
}

// reloadRules перечитывает составы групп и компилирует таблицу правил
// (правило = группа → плагин; атомарная замена).
func (h *Hub) reloadRules() error {
	log := h.root.Named("router")
	groups, err := h.loadGroups()
	if err != nil {
		return err
	}

	var rules []*router.Rule
	for i := range h.cfg.Router.Rules {
		rc := h.cfg.Router.Rules[i]
		group := groups[rc.Name]
		out := h.outputs[rc.Output]
		if out == nil {
			return fmt.Errorf("правило %q: output %q не определён", rc.Name, rc.Output)
		}
		rule := &router.Rule{
			Name: rc.Name, File: group.file, Domains: group.domains,
			CIDRs: group.cidrs, Output: out, Updated: time.Now(),
		}
		h.ruleFiles[group.file] = true
		rules = append(rules, rule)
		log.Infof("правило %q: группа %q (%s) -> %s", rc.Name, rc.Group, ruleSummary(rule), rc.Output)
	}

	h.router.SetRules(rules, h.outputs[h.cfg.Router.Default])
	h.checkTelegramList(rules)
	return nil
}

// compiledGroup — состав группы: домены или CIDR + файл-источник.
type compiledGroup struct {
	typ     string // domain | cidr
	file    string
	domains map[string]struct{}
	cidrs   []netip.Prefix
}

// loadGroups разбирает секцию groups: (+ неявные группы старых правил:
// type+file в правиле = группа с именем правила).
func (h *Hub) loadGroups() (map[string]compiledGroup, error) {
	log := h.root.Named("groups")
	out := make(map[string]compiledGroup)

	for i := range h.cfg.Router.Groups {
		gc := h.cfg.Router.Groups[i]
		if _, dup := out[gc.Name]; dup {
			return nil, fmt.Errorf("группа %q объявлена дважды", gc.Name)
		}
		path := h.resolvePath(gc.File)
		if gc.AutoFetch && gc.Type == "cidr" && h.cfg.Router.TelegramCIDRURL != "" {
			if _, err := os.Stat(path); os.IsNotExist(err) {
				log.Infof("файл группы %q отсутствует — источник telegram_cidr загружает %s", gc.Name, h.cfg.Router.TelegramCIDRURL)
				if err := fetchToFile(h.cfg.Router.TelegramCIDRURL, path); err != nil {
					log.Errorf("источник telegram_cidr: %v — группа стартует пустой, докачка по тикеру", err)
				}
			}
		}
		g, err := compileGroup(gc.Name, gc.Type, path)
		if err != nil {
			if os.IsNotExist(err) {
				log.Warnf("файл группы %q не найден — группа пустая", path)
				g = compiledGroup{typ: gc.Type, file: path, domains: map[string]struct{}{}}
			} else {
				return nil, err
			}
		}
		out[gc.Name] = g
	}

	// старые правила (type+file) = неявные группы с именем правила
	for i := range h.cfg.Router.Rules {
		rc := h.cfg.Router.Rules[i]
		if rc.Group != "" {
			if _, ok := out[rc.Group]; !ok {
				return nil, fmt.Errorf("правило %q: группа %q не определена", rc.Name, rc.Group)
			}
			continue
		}
		if _, ok := out[rc.Name]; ok {
			continue
		}
		g, err := compileGroup(rc.Name, rc.Type, h.resolvePath(rc.File))
		if err != nil {
			if os.IsNotExist(err) {
				log.Warnf("файл правила %q не найден — правило пустое", rc.File)
				g = compiledGroup{typ: rc.Type, file: h.resolvePath(rc.File), domains: map[string]struct{}{}}
			} else {
				return nil, err
			}
		}
		out[rc.Name] = g
	}
	return out, nil
}

// compileGroup читает файл списка в состав группы.
func compileGroup(name, typ, path string) (compiledGroup, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return compiledGroup{}, err
	}
	g := compiledGroup{typ: typ, file: path, domains: map[string]struct{}{}}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch typ {
		case "domain":
			g.domains[strings.ToLower(line)] = struct{}{}
		case "cidr":
			p, err := netip.ParsePrefix(line)
			if err != nil {
				// одиночный IP → /32 или /128
				addr, aerr := netip.ParseAddr(line)
				if aerr != nil {
					continue // некорректные строки пропускаем
				}
				if addr.Is4() {
					p = netip.PrefixFrom(addr, 32)
				} else {
					p = netip.PrefixFrom(addr, 128)
				}
			}
			g.cidrs = append(g.cidrs, p)
		default:
			return compiledGroup{}, fmt.Errorf("группа %q: тип %q не из domain|cidr", name, typ)
		}
	}
	return g, nil
}

// checkTelegramList — «семафор полноты»: каждая заявленная TG-подсеть
// должна быть покрыта каким-нибудь CIDR-правилом. Незакрытые — предупреждение
// (лог) + жёлтый трей. Без автоматики: файл правит оператор.
func (h *Hub) checkTelegramList(rules []*router.Rule) {
	var covered []netip.Prefix
	for _, r := range rules {
		covered = append(covered, r.CIDRs...)
	}
	var gaps []string
	for _, d := range declaredTelegramCIDRs {
		declared, err := netip.ParsePrefix(d)
		if err != nil {
			continue
		}
		ok := false
		for _, c := range covered {
			if c.IsValid() && c.Bits() <= declared.Bits() && c.Contains(declared.Addr()) {
				ok = true
				break
			}
		}
		if !ok {
			gaps = append(gaps, d)
		}
	}
	if len(gaps) > 0 {
		h.root.Named("router").Warnf("CIDR-список телеграма неполон (нет в cidr.txt): %s — добавьте в файл правила",
			strings.Join(gaps, ", "))
	}
	h.tgGaps.Store(gaps)
}

// TelegramGaps — незакрытые заявленные TG-подсети (для трея/UI).
func (h *Hub) TelegramGaps() []string {
	if g, ok := h.tgGaps.Load().([]string); ok {
		return g
	}
	return nil
}

func ruleSummary(r *router.Rule) string {
	switch {
	case len(r.Domains) > 0:
		return fmt.Sprintf("%d доменов -> %s", len(r.Domains), r.Output.Name())
	default:
		return fmt.Sprintf("%d CIDR -> %s", len(r.CIDRs), r.Output.Name())
	}
}

// prefixFromLine — одиночный IP → /32 или /128 (парсинг в compileGroup).

// prefixFromLine — CIDR или одиночный IP.
// prefixFromLine заменён на inline-парсинг netip.ParsePrefix в parseRuleFile.

// fetchToFile скачивает URL в файл (атомарно).
func fetchToFile(url, path string) error {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Watch — фоновый мониторинг файлов правил (hot reload) и ежедневное
// обновление telegram CIDR.
func (h *Hub) Watch(ctx context.Context) {
	interval := h.cfg.Router.PollInterval
	type stamp struct {
		mtime time.Time
		size  int64
	}
	readStamps := func() map[string]stamp {
		cur := make(map[string]stamp)
		for f := range h.ruleFiles {
			if fi, err := os.Stat(f); err == nil {
				cur[f] = stamp{mtime: fi.ModTime(), size: fi.Size()}
			}
		}
		return cur
	}
	prev := readStamps()

	tick := time.NewTicker(interval)
	defer tick.Stop()
	tgTick := time.NewTicker(24 * time.Hour)
	defer tgTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			cur := readStamps()
			changed := false
			for f, s := range cur {
				p, ok := prev[f]
				if !ok || !p.mtime.Equal(s.mtime) || p.size != s.size {
					changed = true
				}
			}
			if changed {
				h.root.Named("router").Infof("изменение файлов правил — перезагрузка")
				if err := h.reloadRules(); err != nil {
					h.root.Named("router").Errorf("hot-reload: %v", err)
				}
				prev = cur
			}
		case <-tgTick.C:
			for i := range h.cfg.Router.Rules {
				rc := h.cfg.Router.Rules[i]
				if rc.AutoFetch && h.cfg.Router.TelegramCIDRURL != "" {
					if err := fetchToFile(h.cfg.Router.TelegramCIDRURL, h.resolvePath(rc.File)); err != nil {
						h.root.Named("router").Errorf("обновление CIDR: %v", err)
					} else {
						_ = h.reloadRules()
					}
				}
			}
		}
	}
}

// Run запускает все слушатели и блокируется до завершения контекста.
func (h *Hub) Run(ctx context.Context) error {
	log := h.root.Named("hub")

	var wg sync.WaitGroup
	for _, l := range h.listeners {
		l := l
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Run(ctx); err != nil {
				log.Errorf("слушатель %s (%s): %v", l.Name(), l.Addr(), err)
			}
		}()
	}

	if h.cfg.Admin.Listen != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.adminSrv.Run(ctx); err != nil && err != http.ErrServerClosed {
				log.Errorf("админка: %v", err)
			}
		}()
		log.Infof("админка: http://%s", h.cfg.Admin.Listen)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		h.Watch(ctx)
	}()

	log.Infof("proxy hub запущен: %d слушателей, %d выходных плагинов", len(h.listeners), len(h.outputs))
	<-ctx.Done()
	log.Infof("завершение работы…")
	return nil
}
