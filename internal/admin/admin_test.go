package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/config"
	"github.com/wzshiming/anyproxy/pkg/forward"
	"github.com/wzshiming/anyproxy/pkg/guard"
)

func newTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	cfg := config.Default()
	cfg.Admin.Username = "admin"
	cfg.Admin.Password = "secret"
	cfg.Normalize()
	cfg.Whitelist = []string{"127.0.0.1"}
	logs := accesslog.New(100)
	g, err := guard.New(cfg.Whitelist, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fwd := forward.NewManager(nil, logs, nil, nil, 0)
	s := New(Options{
		Config:     cfg,
		ConfigPath: filepath.Join(t.TempDir(), "config.json"),
		Forwards:   fwd,
		Logs:       logs,
		Guard:      g,
	})
	mux := http.NewServeMux()
	s.routes(mux)
	ts := httptest.NewServer(s.handler(mux))
	t.Cleanup(func() {
		ts.Close()
		fwd.Stop()
	})
	return s, ts
}

func doJSON(t *testing.T, c *http.Client, method, url string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestMetricsEndpoint(t *testing.T) {
	_, ts := newTestServer(t)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/metrics", nil)
	req.SetBasicAuth("admin", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics code=%d want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content-type=%q", ct)
	}
	body := new(strings.Builder)
	if _, err := io.Copy(body, resp.Body); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# TYPE anyproxy_uptime_seconds gauge",
		"anyproxy_active_connections ",
		"anyproxy_access_log_total ",
	} {
		if !strings.Contains(body.String(), want) {
			t.Errorf("metrics missing %q\n%s", want, body.String())
		}
	}
}

func TestAuthRequired(t *testing.T) {
	_, ts := newTestServer(t)
	defer ts.Client().CloseIdleConnections()
	c := &http.Client{}
	// Unauthenticated state call must be 401.
	code := doJSON(t, c, http.MethodGet, ts.URL+"/api/state", nil, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("code=%d want 401", code)
	}
	// Login with wrong password -> 401.
	code = doJSON(t, c, http.MethodPost, ts.URL+"/api/login", map[string]string{
		"username": "admin", "password": "wrong",
	}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("code=%d want 401", code)
	}
	// Login correctly -> cookie set, state works.
	jar, _ := cookiejar.New(nil)
	c = &http.Client{Jar: jar}
	code = doJSON(t, c, http.MethodPost, ts.URL+"/api/login", map[string]string{
		"username": "admin", "password": "secret",
	}, nil)
	if code != http.StatusOK {
		t.Fatalf("login code=%d", code)
	}
	var state map[string]any
	code = doJSON(t, c, http.MethodGet, ts.URL+"/api/state", nil, &state)
	if code != http.StatusOK {
		t.Fatalf("state code=%d", code)
	}
	if state["config"] == nil {
		t.Fatal("state missing config")
	}
}

func TestForwardsCRUD(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}
	// Authenticate with basic auth.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/forwards", nil)
	req.SetBasicAuth("admin", "secret")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list forward code=%d", resp.StatusCode)
	}

	// Create a rule with an invalid listen -> 400.
	bad := config.ForwardRule{Listen: "nope", Targets: []string{"127.0.0.1:80"}}
	code := doJSONAuthed(t, c, http.MethodPost, ts.URL+"/api/forwards", bad, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("bad rule code=%d want 400", code)
	}

	// Valid rule.
	rule := config.ForwardRule{
		Name:     "test",
		Listen:   "127.0.0.1:0",
		Targets:  []string{"127.0.0.1:80"},
		Strategy: "roundrobin",
	}
	code = doJSONAuthed(t, c, http.MethodPost, ts.URL+"/api/forwards", rule, nil)
	if code != http.StatusOK {
		t.Fatalf("create rule code=%d", code)
	}
	if got := len(s.Config().Forwards); got != 1 {
		t.Fatalf("forwards=%d", got)
	}
	// Delete it.
	code = doJSONAuthed(t, c, http.MethodDelete, ts.URL+"/api/forwards/"+rule.Listen, nil, nil)
	if code != http.StatusOK {
		t.Fatalf("delete code=%d", code)
	}
	if got := len(s.Config().Forwards); got != 0 {
		t.Fatalf("forwards after delete=%d", got)
	}
}

func doJSONAuthed(t *testing.T, c *http.Client, method, url string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, url, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("admin", "secret")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestConfigUpdatePersists(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}
	cfg := s.Config()
	cfg.Whitelist = []string{"10.0.0.0/8", "127.0.0.1"}
	code := doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/config", cfg, nil)
	if code != http.StatusOK {
		t.Fatalf("update config code=%d", code)
	}
	loaded, existed, _, err := config.Load(s.cfgPath)
	if err != nil || !existed {
		t.Fatalf("load persisted: %v existed=%v", err, existed)
	}
	if len(loaded.Whitelist) != 2 {
		t.Fatalf("whitelist=%v", loaded.Whitelist)
	}
}

func TestConfigDeepCopy(t *testing.T) {
	s, _ := newTestServer(t)
	cfg := s.Config()
	cfg.Whitelist = []string{"mutated"}
	cfg.PortRateLimits = []config.PortRateLimit{{Listen: "1080", RateLimitKBps: 1}}
	cfg.PortLimits = []config.PortLimit{{Port: 1, Protocol: "tcp", Mode: "rate", Rate: 1, Action: "drop"}}
	cfg.Admin.AllowedIP = []string{"mutated"}
	cfg.Forwards = append(cfg.Forwards, config.ForwardRule{Name: "x", Listen: "1.2.3.4:1", Targets: []string{"127.0.0.1:1"}})
	fresh := s.Config()
	if len(fresh.Whitelist) != 1 || fresh.Whitelist[0] != "127.0.0.1" {
		t.Fatalf("Whitelist leaked through Config(): %v", fresh.Whitelist)
	}
	if len(fresh.PortRateLimits) != 0 || len(fresh.PortLimits) != 0 || len(fresh.Admin.AllowedIP) != 0 || len(fresh.Forwards) != 0 {
		t.Fatalf("slices leaked through Config(): %+v", fresh)
	}
}

func TestUpdateConfigSaveFailureRollsBack(t *testing.T) {
	s, _ := newTestServer(t)
	// Make the config path unwritable: a directory cannot be replaced by os.Rename.
	dir := filepath.Join(t.TempDir(), "cfgdir")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfgPath = dir
	before := s.Config().Whitelist
	newCfg := s.Config()
	newCfg.Whitelist = []string{"10.0.0.0/8"}
	if _, err := s.UpdateConfig(newCfg); err == nil {
		t.Fatal("expected Save failure")
	}
	after := s.Config().Whitelist
	if len(after) != len(before) || (len(after) > 0 && after[0] != before[0]) {
		t.Fatalf("live config not rolled back: %v -> %v", before, after)
	}
}

func TestConfigRejectsInvalidPortLimits(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}
	cfg := s.Config()
	cfg.PortLimits = []config.PortLimit{{Port: 0, Protocol: "tcp", Mode: "rate", Rate: 10, Action: "drop"}}
	code := doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/config", cfg, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid portLimits code=%d want 400", code)
	}
}

func TestLogsEndpoint(t *testing.T) {
	s, ts := newTestServer(t)
	s.logs.Add(accesslog.Entry{Remote: "127.0.0.1:1", Action: "allow"})
	c := &http.Client{}
	var out struct {
		Entries []any  `json:"entries"`
		Total   uint64 `json:"total"`
	}
	code := doJSONAuthed(t, c, http.MethodGet, ts.URL+"/api/logs?limit=10", nil, &out)
	if code != http.StatusOK {
		t.Fatalf("logs code=%d", code)
	}
	if out.Total != 1 || len(out.Entries) != 1 {
		t.Fatalf("logs out=%+v", out)
	}
}

func TestIptablesBlockUnblock(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}

	// Invalid entry rejected.
	code := doJSONAuthed(t, c, http.MethodPost, ts.URL+"/api/iptables/block",
		map[string]any{"ip": "not-an-ip"}, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid block code=%d want 400", code)
	}
	// Valid block persists to config.
	code = doJSONAuthed(t, c, http.MethodPost, ts.URL+"/api/iptables/block",
		map[string]any{"ip": "1.2.3.4"}, nil)
	if code != http.StatusOK {
		t.Fatalf("block code=%d", code)
	}
	if !containsString(s.Config().Blocked, "1.2.3.4") {
		t.Fatalf("blocked=%v", s.Config().Blocked)
	}
	// Unblock removes it.
	code = doJSONAuthed(t, c, http.MethodPost, ts.URL+"/api/iptables/unblock",
		map[string]any{"ip": "1.2.3.4"}, nil)
	if code != http.StatusOK {
		t.Fatalf("unblock code=%d", code)
	}
	if containsString(s.Config().Blocked, "1.2.3.4") {
		t.Fatalf("blocked still present: %v", s.Config().Blocked)
	}
}

func TestStaticIndexServed(t *testing.T) {
	_, ts := newTestServer(t)
	defer ts.Client().CloseIdleConnections()
	resp, err := http.Get(ts.URL + "/index.html")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("index code=%d", resp.StatusCode)
	}
}

func TestStateIncludesPortMapAndActives(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}
	// Add a forward rule and a live connection.
	cfg := s.Config()
	cfg.Forwards = []config.ForwardRule{{Name: "web", Listen: "0.0.0.0:9000", Targets: []string{"127.0.0.1:80"}}}
	if _, err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var out struct {
		PortMap    []map[string]any `json:"portMap"`
		ActiveList []map[string]any `json:"activeList"`
	}
	code := doJSONAuthed(t, c, http.MethodGet, ts.URL+"/api/state", nil, &out)
	if code != http.StatusOK {
		t.Fatalf("state code=%d", code)
	}
	if len(out.PortMap) < 2 {
		t.Fatalf("portMap=%v", out.PortMap)
	}
	kinds := map[string]bool{}
	for _, m := range out.PortMap {
		if k, ok := m["kind"].(string); ok {
			kinds[k] = true
		}
	}
	if !kinds["proxy"] || !kinds["forward"] || !kinds["admin"] {
		t.Fatalf("kinds=%v", kinds)
	}
	if out.ActiveList == nil {
		t.Fatal("activeList should be present (possibly empty)")
	}
}

func TestHandleConfigRejectsInvalidPortLimits(t *testing.T) {
	s, ts := newTestServer(t)
	c := &http.Client{}
	cfg := s.Config()
	cfg.PortLimits = []config.PortLimit{{Port: 0, Protocol: "tcp", Mode: "rate", Rate: 1, Action: "drop"}}
	if code := doJSONAuthed(t, c, http.MethodPut, ts.URL+"/api/config", cfg, nil); code != http.StatusBadRequest {
		t.Fatalf("invalid port limits via /api/config code=%d want 400", code)
	}
}
