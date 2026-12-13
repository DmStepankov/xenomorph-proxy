// Package router — селективная маршрутизация: списки доменов и CIDR,
// каждому правилу назначен выходной плагин. Таблица заменяется атомарно
// (hot reload без перезапуска).
package router

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Output — выходной плагин (внешний прокси). Адрес цели передаётся как есть:
// hostname резолвится удалённой стороной (или туннелем), IP — соединяется напрямую.
type Output interface {
	Name() string
	Kind() string
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Healthy() bool
	LastError() string
	Dials() uint64
	Failed() uint64
}

// Rule — одно правило маршрутизации.
type Rule struct {
	Name    string
	File    string
	Domains map[string]struct{} // суффиксные домены (пример: youtube.com)
	CIDRs   []netip.Prefix
	Output  Output
	Updated time.Time
}

// MatchDomain — суффиксное совпадение: example.com покрывает и поддомены.
func MatchDomain(host string, domains map[string]struct{}) bool {
	if host == "" {
		return false
	}
	if _, ok := domains[host]; ok {
		return true
	}
	dot := strings.LastIndexByte(host, '.')
	for dot >= 0 {
		if _, ok := domains[host[dot+1:]]; ok {
			return true
		}
		dot = strings.LastIndexByte(host[:dot], '.')
	}
	// отдельный случай: host сам является родителем записи (редко) — не матчится,
	// списки хранят базовые домены ("youtube.com" матчит "www.youtube.com").
	return false
}

// MatchCIDR — вхождение IP в список префиксов (линейный поиск — списки короткие).
func MatchCIDR(ip net.IP, prefixes []netip.Prefix) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip.To16())
	if !ok {
		return false
	}
	if ip.To4() != nil {
		addr = addr.Unmap()
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

type table struct {
	rules      []*Rule
	defaultOut Output
}

// Router — атомарно заменяемая таблица маршрутизации.
type Router struct {
	tbl atomic.Pointer[table]
}

// New создаёт роутер с выходом по умолчанию.
func New(defaultOut Output) *Router {
	r := &Router{}
	r.tbl.Store(&table{defaultOut: defaultOut})
	return r
}

// SetRules заменяет таблицу правил атомарно.
func (r *Router) SetRules(rules []*Rule, def Output) {
	r.tbl.Store(&table{rules: rules, defaultOut: def})
}

// Resolve возвращает output для цели. host может быть пустым (цель — IP),
// ip может быть nil (цель — домен).
func (r *Router) Resolve(host string, ip net.IP) Output {
	t := r.tbl.Load()
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, rule := range t.rules {
		switch {
		case host != "" && len(rule.Domains) > 0 && MatchDomain(host, rule.Domains):
			return rule.Output
		case ip != nil && len(rule.CIDRs) > 0 && MatchCIDR(ip, rule.CIDRs):
			return rule.Output
		}
	}
	return t.defaultOut
}

// RuleView — снимок правила для веб-интерфейса и PAC.
type RuleView struct {
	Name    string    `json:"name"`
	File    string    `json:"file"`
	Kind    string    `json:"kind"` // domain|cidr
	Count   int       `json:"count"`
	Entries []string  `json:"entries"` // домены или CIDR-строки
	Output  string    `json:"output"`
	Updated time.Time `json:"updated"`
}

// View — снимок состояния роутера.
type View struct {
	Default string     `json:"default"`
	Rules   []RuleView `json:"rules"`
}

// Snapshot возвращает снимок для веб-интерфейса.
func (r *Router) Snapshot() View {
	t := r.tbl.Load()
	v := View{Default: t.defaultOut.Name()}
	for _, rule := range t.rules {
		rv := RuleView{Name: rule.Name, File: rule.File, Output: rule.Output.Name(), Updated: rule.Updated}
		if len(rule.Domains) > 0 {
			rv.Kind = "domain"
			rv.Count = len(rule.Domains)
			for d := range rule.Domains {
				rv.Entries = append(rv.Entries, d)
			}
			sort.Strings(rv.Entries)
		} else {
			rv.Kind = "cidr"
			rv.Count = len(rule.CIDRs)
			for _, p := range rule.CIDRs {
				rv.Entries = append(rv.Entries, p.String())
			}
		}
		v.Rules = append(v.Rules, rv)
	}
	return v
}

// SortPrefixes сортирует префиксы (опционально — для детерминированного вывода).
func SortPrefixes(p []netip.Prefix) {
	sort.Slice(p, func(i, j int) bool { return p[i].Addr().Less(p[j].Addr()) })
}
