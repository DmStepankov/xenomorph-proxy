package hub

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"proxyhub/internal/config"
)

func adminWithToken(token string) *Admin {
	h := &Hub{cfg: &config.Config{Admin: config.AdminConfig{Listen: "0.0.0.0:1", Token: token}}}
	return &Admin{hub: h}
}

func TestAdminAuth(t *testing.T) {
	const token = "0123456789abcdef"
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

	cases := []struct {
		name   string
		token  string
		mutate func(*http.Request)
		want   int
	}{
		{"no token in config — open", "", func(*http.Request) {}, http.StatusNoContent},
		{"no credentials", token, func(*http.Request) {}, http.StatusUnauthorized},
		{"bearer", token, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }, http.StatusNoContent},
		{"query", token, func(r *http.Request) { r.URL.RawQuery = "token=" + token }, http.StatusNoContent},
		{"foreign bearer", token, func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }, http.StatusUnauthorized},
		{"foreign query", token, func(r *http.Request) { r.URL.RawQuery = "token=nope" }, http.StatusUnauthorized},
		{"empty bearer with token set", token, func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") }, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		// loopback source (as behind a reverse proxy on the same machine) must not grant a bypass
		req.RemoteAddr = "127.0.0.1:50000"
		tc.mutate(req)
		rec := httptest.NewRecorder()
		adminWithToken(tc.token).auth(ok)(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, rec.Code, tc.want)
		}
	}
}
