// Package hub — assembly and lifecycle: config → outputs → router → listeners
// → admin. Watches rule files and performs hot-reload without a restart.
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

// declaredTelegramCIDRs — the minimal set of subnets announced by Telegram
// (classic DCs + the AGH subnet + the new DCs 194.221.250.0/24, which were
// missing from the official cidr.txt for a long time). Coverage check: if an
// announced subnet is not covered by any CIDR rule — warning in log/tray.
// The official list regularly lags behind Telegram's actual infrastructure.
var declaredTelegramCIDRs = []string{
	"149.154.160.0/20", // DC1–DC4 (entire v4 block)
	"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22",
	"95.161.64.0/20",                                                // AGH
	"194.221.250.0/24",                                              // new DCs (2025+)
	"2001:67c:4e8::/48", "2001:b28:f23d::/48", "2001:b28:f23f::/48", // v6
}

// Hub — a running instance of the proxy hub.
type Hub struct {
	cfg       *config.Config
	cfgPath   string
	root      *logx.Root
	router    *router.Router
	outputs   map[string]router.Output
	listeners []listeners.Listener
	byName    map[string]listeners.Listener

	ruleFiles map[string]bool // rule files to watch
	adminSrv  *Admin
	tgGaps    atomic.Value // []string — announced TG subnets not covered by the list

	trayMux     sync.Mutex
	trayPlugins map[string]*systray.MenuItem // tray toggles (name → item)
}

// New parses the config and assembles all components (without starting).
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

	// output plugins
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

	// listeners: mtproto ones are built first (tgweb references them by name)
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
			// no mtproto found — the relay won't work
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

// Log — the root logger (for the admin UI).
func (h *Hub) Log() *logx.Root { return h.root }

// TraySupported — whether this platform/session has a system tray.
func (h *Hub) TraySupported() bool { return traySupported() }

// Config — the current config.
func (h *Hub) Config() *config.Config { return h.cfg }

// Router — the router.
func (h *Hub) Router() *router.Router { return h.router }

// Outputs — output plugins.
func (h *Hub) Outputs() map[string]router.Output { return h.outputs }

// Listeners — listeners.
func (h *Hub) Listeners() []listeners.Listener { return h.listeners }

// SetOutputEnabled — the "in service" toggle (UI/tray): the state lives in
// config.yaml; a disabled plugin returns 502 to its groups. Idempotent.
func (h *Hub) SetOutputEnabled(name string, on bool) error {
	out, ok := h.outputs[name]
	if !ok {
		return fmt.Errorf("output %q не найден", name)
	}
	if eo, ok := out.(*outputs.EnabledOutput); ok {
		if eo.Enabled() == on {
			return nil // no-op: toggle is already in this state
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

// IsOutputEnabled — the toggle state (UI/tray).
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

// UpdateRuleOutput — reassigning "rule/group → plugin" at runtime:
// atomic table rebuild, the state lives in config.yaml.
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

// UpdateDefaultOutput — changing the default output at runtime (UI dropdown).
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

// SaveRuleFile atomically writes a list file (rule/group) and
// reloads the rules. Works both for the old rule form (file inside the rule)
// and the new one (group file).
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

// ReloadRules re-reads the rule files (button in the UI).
func (h *Hub) ReloadRules() error { return h.reloadRules() }

// ReloadOutput rebuilds a plugin from its config (↻ button in UI/tray):
// validation by building, atomic map swap, rule relinking.
// Existing connections finish up; new ones go through the new plugin.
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

// OutputYAML returns the current plugin config as YAML (editor in the UI).
func (h *Hub) OutputYAML(name string) (string, error) {
	for i := range h.cfg.Outputs {
		if h.cfg.Outputs[i].Name == name {
			data, err := yaml.Marshal(h.cfg.Outputs[i])
			return string(data), err
		}
	}
	return "", fmt.Errorf("output %q не найден", name)
}

// UpdateOutput applies a YAML fragment of the plugin config: validation by
// building, config update, saving config.yaml (the file's comments are lost),
// plugin rebuild.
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

// saveConfigYaml rewrites config.yaml with the current config (comments
// of the original file are lost).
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

// RestartService — graceful shutdown with exit code 0: the supervisor
// (systemd Restart=always / launchd KeepAlive) brings the process back up.
// Without a supervisor the process simply exits.
func (h *Hub) RestartService() {
	h.root.Named("hub").Infof("перезапуск сервиса по запросу из админки")
	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
}

// resolvePath — rule file path relative to the config.
func (h *Hub) resolvePath(file string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(filepath.Dir(h.cfgPath), file)
}

// readRuleFile — reads a rule file.
func (h *Hub) readRuleFile(file string) (string, error) {
	data, err := os.ReadFile(h.resolvePath(file))
	return string(data), err
}

// reloadRules re-reads group contents and compiles the rule table
// (rule = group → plugin; atomic replacement).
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

// compiledGroup — compiled group contents: domains or CIDRs + source file.
type compiledGroup struct {
	typ     string // domain | cidr
	file    string
	domains map[string]struct{}
	cidrs   []netip.Prefix
}

// loadGroups parses the groups section (+ implicit groups of legacy rules:
// type+file inside a rule = a group named after the rule).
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

	// legacy rules (type+file) = implicit groups named after the rule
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

// compileGroup reads a list file into compiled group contents.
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
				// single IP → /32 or /128
				addr, aerr := netip.ParseAddr(line)
				if aerr != nil {
					continue // skipping malformed lines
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

// checkTelegramList — the "completeness semaphore": every announced TG
// subnet must be covered by some CIDR rule. Uncovered ones — a warning
// (log) + a yellow tray. No automation: the operator edits the file.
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

// TelegramGaps — uncovered announced TG subnets (for tray/UI).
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

// prefixFromLine — single IP → /32 or /128 (parsing in compileGroup).

// prefixFromLine — CIDR or single IP.
// prefixFromLine replaced by inline netip.ParsePrefix parsing in parseRuleFile.

// fetchToFile downloads a URL into a file (atomically).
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

// Watch — background monitoring of rule files (hot reload) and daily
// telegram CIDR updates.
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

// Run starts all listeners and blocks until the context is done.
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
