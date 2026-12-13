// Package router — selective routing: domain and CIDR lists, every rule
// mapped to an output plugin. The rule table is swapped atomically
// (hot reload without a restart).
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

// Output — an output plugin (upstream proxy). The target address is passed
// as-is: a hostname is resolved by the remote side (or through the tunnel),
// an IP is dialed directly.
type Output interface {
	Name() string
	Kind() string
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Healthy() bool
	LastError() string
	Dials() uint64
	Failed() uint64
}

// Rule — a single routing rule.
type Rule struct {
	Name    string
	File    string
	Domains map[string]struct{} // suffix domains (e.g. youtube.com)
	CIDRs   []netip.Prefix
	Output  Output
	Updated time.Time
}

// MatchDomain — suffix match: example.com covers its subdomains too.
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
	// edge case: host is itself the parent of an entry (rare) — no match;
	// lists store base domains ("youtube.com" matches "www.youtube.com").
	return false
}

// MatchCIDR — IP membership in a prefix list (linear scan — the lists are short).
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

// Router — an atomically swappable routing table.
type Router struct {
	tbl atomic.Pointer[table]
}

// New creates a router with the default output.
func New(defaultOut Output) *Router {
	r := &Router{}
	r.tbl.Store(&table{defaultOut: defaultOut})
	return r
}

// SetRules atomically replaces the rule table.
func (r *Router) SetRules(rules []*Rule, def Output) {
	r.tbl.Store(&table{rules: rules, defaultOut: def})
}

// Resolve returns the output for a target. host may be empty (target is an
// IP), ip may be nil (target is a domain).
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

// RuleView — a rule snapshot for the web UI and PAC.
type RuleView struct {
	Name    string    `json:"name"`
	File    string    `json:"file"`
	Kind    string    `json:"kind"` // domain|cidr
	Count   int       `json:"count"`
	Entries []string  `json:"entries"` // domains or CIDR strings
	Output  string    `json:"output"`
	Updated time.Time `json:"updated"`
}

// View — a snapshot of the router state.
type View struct {
	Default string     `json:"default"`
	Rules   []RuleView `json:"rules"`
}

// Snapshot returns a snapshot for the web UI.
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

// SortPrefixes sorts prefixes (optional — for deterministic output).
func SortPrefixes(p []netip.Prefix) {
	sort.Slice(p, func(i, j int) bool { return p[i].Addr().Less(p[j].Addr()) })
}
