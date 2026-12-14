package config

import (
	"strings"
	"testing"
)

func TestIsLoopbackListen(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:31780":   true,
		"127.1.2.3:80":      true,
		"[::1]:31780":       true,
		"localhost:31780":   true,
		"LOCALHOST:1":       true,
		"0.0.0.0:31780":     false,
		":31780":            false,
		"[::]:31780":        false,
		"192.168.1.5:31780": false,
		"example.org:80":    false,
		"127.0.0.1":         false, // no port — not a valid listen
		"":                  false,
	}
	for addr, want := range cases {
		if got := IsLoopbackListen(addr); got != want {
			t.Errorf("IsLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestValidateAdmin(t *testing.T) {
	long := strings.Repeat("a", 16)
	cases := []struct {
		name    string
		admin   AdminConfig
		wantErr string
	}{
		{"disabled", AdminConfig{}, ""},
		{"loopback without token", AdminConfig{Listen: "127.0.0.1:31780"}, ""},
		{"loopback with token", AdminConfig{Listen: "127.0.0.1:31780", Token: long}, ""},
		{"0.0.0.0 without token", AdminConfig{Listen: "0.0.0.0:31780"}, "admin.token"},
		{"empty host without token", AdminConfig{Listen: ":31780"}, "admin.token"},
		{"public with short token", AdminConfig{Listen: "0.0.0.0:31780", Token: "short"}, "too short"},
		{"public with token", AdminConfig{Listen: "0.0.0.0:31780", Token: long}, ""},
	}
	for _, tc := range cases {
		c := &Config{Admin: tc.admin}
		err := c.validateAdmin()
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error %v, expected to contain %q", tc.name, err, tc.wantErr)
		}
	}
}
