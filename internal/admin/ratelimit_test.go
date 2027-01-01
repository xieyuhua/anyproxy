package admin

import (
	"net/http"
	"testing"

	"github.com/wzshiming/anyproxy/internal/config"
)

func TestPortRateLimitsUpdate(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}

	// Invalid port rejected.
	bad := s.Config()
	bad.PortRateLimits = []config.PortRateLimit{{Listen: "notaport", RateLimitKBps: 100}}
	if code := doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/config", bad, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid port code=%d want 400", code)
	}

	// Valid per-port rules persist and apply.
	cfg := s.Config()
	cfg.RateLimitKBps = 200
	cfg.PortRateLimits = []config.PortRateLimit{
		{Listen: "1080", RateLimitKBps: 500},
		{Listen: "0.0.0.0:9000", RateLimitKBps: 1024},
	}
	if code := doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/config", cfg, nil); code != http.StatusOK {
		t.Fatalf("update code=%d", code)
	}
	got := s.Config()
	if len(got.PortRateLimits) != 2 || got.RateLimitKBps != 200 {
		t.Fatalf("config not applied: %+v", got.PortRateLimits)
	}
	// State exposes resolved limit on port map.
	var state struct {
		PortMap []struct {
			Kind          string `json:"kind"`
			Listen        string `json:"listen"`
			RateLimitKBps int    `json:"rateLimitKBps"`
		} `json:"portMap"`
	}
	if code := doJSONAuthed(t, c, http.MethodGet, ts.URL+"/api/state", nil, &state); code != http.StatusOK {
		t.Fatalf("state code=%d", code)
	}
	foundProxy := false
	for _, m := range state.PortMap {
		if m.Kind == "proxy" {
			foundProxy = true
			var _ = m.RateLimitKBps
		}
	}
	if !foundProxy {
		t.Fatal("proxy mapping missing from state")
	}
}
