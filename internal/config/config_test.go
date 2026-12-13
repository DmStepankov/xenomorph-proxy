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
		"127.0.0.1":         false, // нет порта — не валидный listen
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
		{"выключена", AdminConfig{}, ""},
		{"loopback без токена", AdminConfig{Listen: "127.0.0.1:31780"}, ""},
		{"loopback с токеном", AdminConfig{Listen: "127.0.0.1:31780", Token: long}, ""},
		{"0.0.0.0 без токена", AdminConfig{Listen: "0.0.0.0:31780"}, "admin.token"},
		{"пустой хост без токена", AdminConfig{Listen: ":31780"}, "admin.token"},
		{"публичный с коротким токеном", AdminConfig{Listen: "0.0.0.0:31780", Token: "short"}, "слишком короткий"},
		{"публичный с токеном", AdminConfig{Listen: "0.0.0.0:31780", Token: long}, ""},
	}
	for _, tc := range cases {
		c := &Config{Admin: tc.admin}
		err := c.validateAdmin()
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: неожиданная ошибка: %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: ошибка %v, ожидалась с %q", tc.name, err, tc.wantErr)
		}
	}
}
