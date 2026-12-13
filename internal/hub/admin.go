// Package admin — минималистичный веб-интерфейс: индикаторы состояния,
// централизованный просмотр логов (SSE), редактирование списков сайтов,
// hot-reload, генерация PAC.
package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"proxyhub/internal/listeners"
	"proxyhub/internal/logx"
	"proxyhub/internal/outputs"
	"proxyhub/internal/router"
)

// version — версия сборки (задаётся -ldflags).
var version = "dev"

// Admin — HTTP-сервер управления.
type Admin struct {
	hub *Hub
	mux *http.ServeMux
}

// NewAdmin создаёт сервер админки.
func NewAdmin(h *Hub) *Admin {
	a := &Admin{hub: h, mux: http.NewServeMux()}
	a.mux.HandleFunc("/", a.auth(a.handleIndex))
	a.mux.HandleFunc("/api/status", a.auth(a.handleStatus))
	a.mux.HandleFunc("/api/logs", a.auth(a.handleLogs))
	a.mux.HandleFunc("/api/rules", a.auth(a.handleRules))
	a.mux.HandleFunc("/api/rules/save", a.auth(a.handleRulesSave))
	a.mux.HandleFunc("/api/reload", a.auth(a.handleReload))
	a.mux.HandleFunc("/api/service/restart", a.auth(a.handleServiceRestart))
	a.mux.HandleFunc("/api/outputs/{name}", a.auth(a.handleOutput))
	a.mux.HandleFunc("/api/outputs/{name}/reload", a.auth(a.handleOutputReload))
	a.mux.HandleFunc("/api/outputs/{name}/enable", a.auth(a.handleOutputEnable))
	a.mux.HandleFunc("/api/outputs/{name}/disable", a.auth(a.handleOutputDisable))
	a.mux.HandleFunc("/api/rules/{name}/output", a.auth(a.handleRuleOutput))
	a.mux.HandleFunc("/api/router/default", a.auth(a.handleDefaultOutput))
	a.mux.HandleFunc("/pac", a.auth(a.handlePAC))
	return a
}

// Run запускает HTTP-сервер админки.
func (a *Admin) Run(ctx context.Context) error {
	srv := &http.Server{Addr: a.hub.cfg.Admin.Listen, Handler: a.mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	return srv.ListenAndServe()
}

// auth — проверка токена. Токен пуст → админка без авторизации (конфиг допускает
// это только при loopback-listen, см. config.validateAdmin). Токен задан →
// требуется всегда, без исключения для loopback: за реверс-прокси на той же
// машине все запросы приходят с 127.0.0.1, и такое исключение обнулило бы защиту.
func (a *Admin) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		token := a.hub.cfg.Admin.Token
		if token == "" {
			next(w, req)
			return
		}
		got := req.URL.Query().Get("token") // EventSource не умеет заголовки
		if h, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer "); ok {
			got = h
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1 {
			next(w, req)
			return
		}
		if req.URL.Path == "/" {
			// страница входа вместо голого 401: токен вводится один раз,
			// UI сохраняет его в localStorage и дальше ходит сам.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(loginHTML))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
	}
}

// handleOutput — GET: YAML-конфиг плагина; PUT: применить YAML-фрагмент
// (валидация построением + пересоздание плагина + запись config.yaml).
func (a *Admin) handleOutput(w http.ResponseWriter, req *http.Request) {
	name := req.PathValue("name")
	switch req.Method {
	case http.MethodGet:
		y, err := a.hub.OutputYAML(name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		_, _ = w.Write([]byte(y))
	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := a.hub.UpdateOutput(name, body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleOutputReload — POST: пересоздать плагин из его конфига (кнопка ↻).
func (a *Admin) handleOutputReload(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := a.hub.ReloadOutput(req.PathValue("name")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleServiceRestart — POST: graceful выход кодом 0 (супервизор поднимет).
func (a *Admin) handleServiceRestart(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	a.hub.RestartService()
}

// handleDefaultOutput — POST: смена default-выхода роутера на лету
// (тело: {"output": "имя"}); атомарная пересборка таблицы.
func (a *Admin) handleDefaultOutput(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Output string `json:"output"`
	}
	if err := json.NewDecoder(io.LimitReader(req.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, "json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := a.hub.UpdateDefaultOutput(body.Output); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleOutputEnable / handleOutputDisable — POST: тумблер «в эксплуатации»
// (идемпотентен; выведенный плагин = 502 его группам).
func (a *Admin) handleOutputEnable(w http.ResponseWriter, req *http.Request) {
	a.outputToggle(w, req, true)
}

func (a *Admin) handleOutputDisable(w http.ResponseWriter, req *http.Request) {
	a.outputToggle(w, req, false)
}

func (a *Admin) outputToggle(w http.ResponseWriter, req *http.Request, on bool) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := a.hub.SetOutputEnabled(req.PathValue("name"), on); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRuleOutput — POST: переназначение «правило/группа → плагин»
// (тело: {"output": "имя"}); атомарная пересборка таблицы.
func (a *Admin) handleRuleOutput(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Output string `json:"output"`
	}
	if err := json.NewDecoder(io.LimitReader(req.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, "json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := a.hub.UpdateRuleOutput(req.PathValue("name"), body.Output); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- обработчики ---

func (a *Admin) handleIndex(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path != "/" {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(adminHTML))
}

type statusJSON struct {
	Version   string            `json:"version"`
	Uptime    float64           `json:"uptime"`
	Listeners []listenerJSON    `json:"listeners"`
	Outputs   []outputJSON      `json:"outputs"`
	Router    router.View       `json:"router"`
	TgLinks   map[string]string `json:"tg_links"`
}

type listenerJSON struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Addr string `json:"addr"`
	Up   bool   `json:"up"`
}

type outputJSON struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Healthy   bool   `json:"healthy"`
	LastError string `json:"last_error,omitempty"`
	Enabled   bool   `json:"enabled"`
	Dials     uint64 `json:"dials"`
	Failed    uint64 `json:"failed"`
}

var startTime = time.Now()

func (a *Admin) handleStatus(w http.ResponseWriter, req *http.Request) {
	st := statusJSON{
		Version: version,
		Uptime:  time.Since(startTime).Seconds(),
		TgLinks: make(map[string]string),
	}
	for _, l := range a.hub.listeners {
		st.Listeners = append(st.Listeners, listenerJSON{
			Name: l.Name(), Type: l.Kind(), Addr: l.Addr(), Up: l.Healthy(),
		})
		if l.Kind() == "mtproto" {
			st.TgLinks[l.Name()] = listeners.TgLink(l, "")
		}
		if l.Kind() == "tgweb" {
			if tl, ok := l.(interface{ ClientLink() string }); ok {
				st.TgLinks[l.Name()] = tl.ClientLink()
			}
		}
	}
	for name, o := range a.hub.outputs {
		enabled := true
		if eo, ok := o.(*outputs.EnabledOutput); ok {
			enabled = eo.Enabled()
		}
		st.Outputs = append(st.Outputs, outputJSON{
			Name: name, Kind: o.Kind(), Healthy: o.Healthy(), Enabled: enabled,
			LastError: o.LastError(), Dials: o.Dials(), Failed: o.Failed(),
		})
	}
	st.Router = a.hub.router.Snapshot()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(st)
}

func (a *Admin) handleLogs(w http.ResponseWriter, req *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no flush", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")

	// история
	for _, line := range a.hub.root.Snapshot(2000) {
		fmt.Fprintf(w, "data: %s\n\n", logLineJSON(line))
	}
	fl.Flush()

	ch, unsub := a.hub.root.Subscribe()
	defer unsub()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case line, ok := <-ch:
			if !ok {
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", logLineJSON(line))
			fl.Flush()
		case <-heartbeat.C:
			fmt.Fprint(w, ": keepalive\n\n")
			fl.Flush()
		case <-req.Context().Done():
			return
		}
	}
}

func logLineJSON(l logx.Line) string {
	type line struct {
		Time      string `json:"time"`
		Level     string `json:"level"`
		Component string `json:"component"`
		Message   string `json:"message"`
	}
	out, _ := json.Marshal(line{
		Time:      l.Time.Format("15:04:05.000"),
		Level:     l.Level.String(),
		Component: l.Component,
		Message:   l.Message,
	})
	return string(out)
}

type rulesRequest struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

func (a *Admin) handleRules(w http.ResponseWriter, req *http.Request) {
	type ruleFile struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		File    string `json:"file"`
		Output  string `json:"output"`
		Content string `json:"content"`
	}
	var out []ruleFile
	for i := range a.hub.cfg.Router.Rules {
		rc := a.hub.cfg.Router.Rules[i]
		content, _ := a.hub.readRuleFile(rc.File)
		out = append(out, ruleFile{
			Name: rc.Name, Type: rc.Type, File: rc.File, Output: rc.Output, Content: content,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (a *Admin) handleRulesSave(w http.ResponseWriter, req *http.Request) {
	var r rulesRequest
	if err := json.NewDecoder(req.Body).Decode(&r); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := a.hub.SaveRuleFile(r.Name, r.Content); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) handleReload(w http.ResponseWriter, req *http.Request) {
	if err := a.hub.ReloadRules(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePAC — генерация PAC-файла из текущих правил
// (преемник gen-pac.sh из maintenance): доменные правила — массивом,
// CIDR-правила — через dnsResolve+isInNet.
func (a *Admin) handlePAC(w http.ResponseWriter, req *http.Request) {
	proxyType := req.URL.Query().Get("type") // socks5|http
	if proxyType != "http" {
		proxyType = "socks5"
	}
	host := req.URL.Query().Get("host")
	port := req.URL.Query().Get("port")
	if host == "" || port == "" {
		host, port = "127.0.0.1", "31781"
	}
	proxyStr := fmt.Sprintf("%s %s:%s", map[string]string{"socks5": "SOCKS5", "http": "PROXY"}[proxyType], host, port)

	view := a.hub.router.Snapshot()

	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	fmt.Fprint(w, "// Автогенерируется proxy hub — не редактировать вручную\n")
	fmt.Fprint(w, "function FindProxyForURL(url, host) {\n")
	fmt.Fprint(w, "    if (isPlainHostName(host) || shExpMatch(host, \"localhost*\")) return \"DIRECT\";\n")
	// приватные сети — всегда мимо прокси (роутеры/локальные админки)
	for _, priv := range []string{"10.0.0.0|255.0.0.0", "172.16.0.0|255.240.0.0", "192.168.0.0|255.255.0.0", "100.64.0.0|255.192.0.0", "127.0.0.0|255.0.0.0"} {
		p := strings.SplitN(priv, "|", 2)
		fmt.Fprintf(w, "    if (isInNet(dnsResolve(host), %q, %q)) return \"DIRECT\";\n", p[0], p[1])
	}

	var domainEntries []string
	var cidrEntries []string
	for _, r := range view.Rules {
		if r.Kind == "domain" {
			domainEntries = append(domainEntries, r.Entries...)
		} else {
			cidrEntries = append(cidrEntries, r.Entries...)
		}
	}

	fmt.Fprint(w, "    var proxied = [")
	for i, d := range domainEntries {
		if i > 0 {
			fmt.Fprint(w, ", ")
		}
		fmt.Fprintf(w, "%q", d)
	}
	fmt.Fprint(w, "];\n")
	fmt.Fprint(w, "    for (var i = 0; i < proxied.length; i++) {\n")
	fmt.Fprintf(w, "        if (host === proxied[i] || host.endsWith(\".\" + proxied[i])) return \"%s\";\n", proxyStr)
	fmt.Fprint(w, "    }\n")

	// CIDR-правила (например Telegram): совпадение по резолву домена
	for _, cidr := range cidrEntries {
		fmt.Fprintf(w, "    if (isInNet(dnsResolve(host), %q)) return %q;\n", cidr, proxyStr)
	}

	fmt.Fprint(w, "    return \"DIRECT\";\n}\n")
}
