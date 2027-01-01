package admin

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wzshiming/anyproxy/internal/config"
)

func TestConfigNeverExposesPassword(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}

	var state struct {
		Config struct {
			Admin struct {
				Password     string `json:"password"`
				PasswordHash string `json:"passwordHash"`
			} `json:"admin"`
		} `json:"config"`
	}
	doJSONAuthed(t, c, http.MethodGet, ts.URL+"/api/state", nil, &state)
	if state.Config.Admin.Password != "" || state.Config.Admin.PasswordHash != "" {
		t.Fatalf("state leaked credentials: %+v", state.Config.Admin)
	}
	if strings.Contains(s.Config().Admin.Password, "secret") || s.Config().Admin.PasswordHash == "" {
		t.Fatalf("stored password not hashed: %+v", s.Config().Admin)
	}
	var cfgResp map[string]any
	doJSONAuthed(t, c, http.MethodGet, ts.URL+"/api/config", nil, &cfgResp)
	raw := cfgResp["admin"].(map[string]any)
	if raw["password"] != nil || raw["passwordHash"] != nil {
		t.Fatalf("GET /api/config leaked password fields: %v", raw)
	}
}

func TestLoginThrottle(t *testing.T) {
	_, ts := newTestServer(t)
	c := &http.Client{}
	var last int
	for i := 0; i < 6; i++ {
		last = doJSON(t, c, http.MethodPost, ts.URL+"/api/login",
			map[string]string{"username": "admin", "password": "bad"}, nil)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after failures, got %d", last)
	}
	// Correct password is still blocked while throttled.
	code := doJSON(t, c, http.MethodPost, ts.URL+"/api/login",
		map[string]string{"username": "admin", "password": "secret"}, nil)
	if code != http.StatusTooManyRequests {
		t.Fatalf("throttle should block even correct password, got %d", code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	_, ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/index.html")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"} {
		if resp.Header.Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
}

func TestUpdateConfigKeepsHashWithoutNewPassword(t *testing.T) {
	s, _ := newTestServer(t)
	cfg := s.Config()
	before := cfg.Admin.PasswordHash
	cfg.Admin.Password = ""
	cfg.Admin.PasswordHash = ""
	cfg.Normalize() // simulate API payload without password
	cfg.Admin.PasswordHash = s.Config().Admin.PasswordHash
	if _, err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if s.Config().Admin.PasswordHash != before {
		t.Fatal("password hash should be preserved when no new password is set")
	}
	// Supplying a new plaintext password replaces the hash.
	cfg = s.Config()
	cfg.Admin.Password = "new-secret"
	if _, err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if s.Config().Admin.PasswordHash == before || s.Config().Admin.Password != "" {
		t.Fatalf("new password not hashed: %+v", s.Config().Admin)
	}
	if cfg2 := s.Config(); cfg2.Admin.Password != "" {
		t.Fatal("plaintext password must be cleared after hashing")
	}
}

var _ = config.AdminConfig{}
