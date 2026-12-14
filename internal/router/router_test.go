package router

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// mockOutput — a stub output plugin.
type mockOutput struct{ name string }

func (m *mockOutput) Name() string                                                 { return m.name }
func (m *mockOutput) Kind() string                                                 { return "mock" }
func (m *mockOutput) DialContext(_ context.Context, _, _ string) (net.Conn, error) { return nil, nil }
func (m *mockOutput) Healthy() bool                                                { return true }
func (m *mockOutput) LastError() string                                            { return "" }
func (m *mockOutput) Dials() uint64                                                { return 0 }
func (m *mockOutput) Failed() uint64                                               { return 0 }

func mustRule(name string, domains map[string]struct{}, cidrs []netip.Prefix, out Output) *Rule {
	return &Rule{Name: name, Domains: domains, CIDRs: cidrs, Output: out}
}

func TestMatchDomain(t *testing.T) {
	domains := map[string]struct{}{
		"youtube.com": {}, "t.me": {}, "cdn.telegram.org": {},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"youtube.com", true},
		{"www.youtube.com", true},
		{"a.b.c.youtube.com", true},
		{"notyoutube.com", false},      // a substring, but not a subdomain
		{"youtube.com.evil.ru", false}, // trailing suffix does not match
		{"t.me", true},
		{"telegram.org", false}, // not in the list by itself
		{"web.telegram.org", false},
		{"cdn.telegram.org", true},
		{"cdnx.telegram.org", false}, // not a suffix of cdn.telegram.org
	}
	for _, c := range cases {
		if got := MatchDomain(c.host, domains); got != c.want {
			t.Errorf("MatchDomain(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestMatchCIDR(t *testing.T) {
	// official Telegram ranges
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("149.154.160.0/20"),
		netip.MustParsePrefix("91.108.4.0/22"),
		netip.MustParsePrefix("95.161.64.0/20"),
	}
	cases := []struct {
		ip   string
		want bool
	}{
		{"149.154.167.51", true}, // DC2
		{"149.154.160.0", true},
		{"149.154.175.255", true},
		{"149.154.176.0", false}, // just past the range
		{"91.108.5.1", true},
		{"91.109.0.1", false},
		{"95.161.64.1", true},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if got := MatchCIDR(ip, prefixes); got != c.want {
			t.Errorf("MatchCIDR(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestResolve(t *testing.T) {
	direct := &mockOutput{name: "direct"}
	xray := &mockOutput{name: "xray"}
	awg := &mockOutput{name: "awg"}

	r := New(direct)
	rules := []*Rule{
		mustRule("sites", map[string]struct{}{"youtube.com": {}}, nil, xray),
		mustRule("tg", nil, []netip.Prefix{netip.MustParsePrefix("149.154.160.0/20")}, awg),
	}
	r.SetRules(rules, direct)

	// domain → xray
	if got := r.Resolve("www.youtube.com", nil); got.Name() != "xray" {
		t.Errorf("domain: %s, want xray", got.Name())
	}
	// IP within the range → awg
	if got := r.Resolve("", net.ParseIP("149.154.167.51")); got.Name() != "awg" {
		t.Errorf("telegram IP: %s, want awg", got.Name())
	}
	// domain match when both a domain and an IP are present (the domain wins —
	// the client sent a hostname, so resolution happens at the output)
	if got := r.Resolve("youtube.com", net.ParseIP("8.8.8.8")); got.Name() != "xray" {
		t.Errorf("domain+IP: %s, want xray", got.Name())
	}
	// nothing matched → default
	if got := r.Resolve("example.org", nil); got.Name() != "direct" {
		t.Errorf("default: %s, want direct", got.Name())
	}
}
