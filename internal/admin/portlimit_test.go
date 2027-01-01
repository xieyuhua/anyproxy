package admin

import (
	"net/http"
	"testing"

	"github.com/wzshiming/anyproxy/internal/config"
)

func TestPortLimitsAPI(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}

	// Save valid HAProxy-style rules.
	limits := []config.PortLimit{
		{ID: "1", Name: "web", Protocol: "tcp", Port: 9000, Mode: "rate", Rate: 100, Action: "drop", Enabled: true},
		{ID: "2", Name: "api", Protocol: "tcp", Port: 9001, Mode: "hashlimit", Rate: 50, Action: "reject", Enabled: true},
		{ID: "3", Name: "db", Protocol: "tcp", Port: 9002, Mode: "connlimit", ConnLimit: 10, Action: "drop", Enabled: false},
	}
	code := doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/portlimits",
		map[string]any{"limits": limits}, nil)
	if code != http.StatusOK {
		t.Fatalf("save limits code=%d", code)
	}
	if got := s.Config().PortLimits; len(got) != 3 {
		t.Fatalf("stored limits=%+v", got)
	}

	// Invalid rule rejected.
	bad := []config.PortLimit{{Name: "bad", Protocol: "tcp", Port: 70000, Mode: "rate", Rate: 1}}
	code = doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/portlimits",
		map[string]any{"limits": bad}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid limits code=%d want 400", code)
	}

	// Preview renders the iptables-restore script.
	var prev struct {
		Script  string `json:"script"`
		Enabled int    `json:"enabled"`
		Chain   string `json:"chain"`
	}
	code = doJSONAuthed(t, c, http.MethodPost, ts.URL+"/api/portlimits/preview",
		map[string]any{"limits": limits}, &prev)
	if code != http.StatusOK {
		t.Fatalf("preview code=%d", code)
	}
	if prev.Enabled != 2 || prev.Chain == "" {
		t.Fatalf("preview=%+v", prev)
	}
	if !containsSub(prev.Script, "--dport 9000") || !containsSub(prev.Script, "--hashlimit-above 50/sec") ||
		!containsSub(prev.Script, "-A INPUT -j "+prev.Chain) {
		t.Fatalf("script=%s", prev.Script)
	}
	// Disabled connlimit rule must not appear.
	if containsSub(prev.Script, "--dport 9002") {
		t.Fatalf("disabled rule leaked into script: %s", prev.Script)
	}
}

func TestPortLimitsGetEmpty(t *testing.T) {
	_, ts := newTestServer(t)
	c := &http.Client{}
	var out []config.PortLimit
	code := doJSONAuthed(t, c, http.MethodGet, ts.URL+"/api/portlimits", nil, &out)
	if code != http.StatusOK {
		t.Fatalf("get code=%d", code)
	}
	if out == nil {
		t.Fatal("expected empty array, not null")
	}
}

func containsSub(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestUpdateConfigNicknameProxyCredentials(t *testing.T) {
	s, _ := newTestServer(t)
	cfg := s.Config()
	cfg.ProxyURL = "alice:secret@0.0.0.0:1080"
	restart, err := s.UpdateConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !restart {
		t.Fatal("changing proxy credentials should require restart")
	}
	// Same credentials, no restart flag from proxy side.
	restart, err = s.UpdateConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if restart {
		t.Fatal("unchanged config should not require restart")
	}
}
