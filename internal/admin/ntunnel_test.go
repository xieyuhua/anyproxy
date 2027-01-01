package admin

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func ntunnelPost(t *testing.T, c *http.Client, rawURL string, form url.Values) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func TestNTunnelRequiresAuthWithBasicChallenge(t *testing.T) {
	_, ts := newTestServer(t)
	client := &http.Client{}
	for _, path := range []string{"/ntunnel_mysql.php", "/ntunnel_pgsql.php", "/ntunnel_sqlite.php", "/ntunnel_ora.php"} {
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s code=%d want 401", path, resp.StatusCode)
		}
		if got := resp.Header.Get("WWW-Authenticate"); got != `Basic realm="anyproxy"` {
			t.Fatalf("%s WWW-Authenticate=%q", path, got)
		}
	}
}

func TestNTunnelBasicAuthFlow(t *testing.T) {
	_, ts := newTestServer(t)
	client := &http.Client{}
	do := func(method, path string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "secret")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, body
	}

	// Test pages render for every backend.
	for _, path := range []string{"/ntunnel_mysql.php", "/ntunnel_pgsql.php", "/ntunnel_sqlite.php", "/ntunnel_ora.php"} {
		resp, body := do(http.MethodGet, path)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s code=%d want 200", path, resp.StatusCode)
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s content-type=%q", path, resp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(body), "TestServerForm") {
			t.Fatalf("%s missing test form", path)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
			t.Fatalf("%s csp=%q", path, csp)
		}
	}

	// End-to-end SQLite tunnel: create a database, then query it.
	dbPath := filepath.Join(t.TempDir(), "admin.db")
	authed := &http.Client{}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/ntunnel_sqlite.php", strings.NewReader(url.Values{
		"actn": {"3"}, "dbfile": {dbPath}, "version": {"1"},
	}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", "secret")
	resp, err := authed.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	createBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create code=%d", resp.StatusCode)
	}
	if errno := binary.BigEndian.Uint32(createBody[6:10]); errno != 0 {
		t.Fatalf("create errno=%d body=%x", errno, createBody)
	}

	form := url.Values{
		"actn": {"Q"}, "dbfile": {dbPath},
	}
	form.Add("q", "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
	form.Add("q", "INSERT INTO t (name) VALUES ('bob')")
	form.Add("q", "SELECT id, name FROM t")
	req, err = http.NewRequest(http.MethodPost, ts.URL+"/ntunnel_sqlite.php", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", "secret")
	resp, err = authed.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("query code=%d", resp.StatusCode)
	}
	if len(body) <= 16 {
		t.Fatalf("query response too short: %d bytes", len(body))
	}
	if errno := binary.BigEndian.Uint32(body[6:10]); errno != 0 {
		t.Fatalf("query errno=%d", errno)
	}
	if !strings.Contains(string(body), "bob") {
		t.Fatalf("query response missing row value: %x", body)
	}
}

func TestNTunnelConfigRoundTripAndValidation(t *testing.T) {
	s, ts := newTestServer(t)
	client := &http.Client{}

	cfg := s.Config()
	cfg.NTunnel.AllowedHosts = []string{"db.internal.example"}
	cfg.NTunnel.SQLiteDir = t.TempDir()
	cfg.NTunnel.TimeoutSec = 120
	cfg.NTunnel.ConnectTimeoutSec = 5

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/config", strings.NewReader(mustJSON(t, cfg)))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("admin", "secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put config code=%d", resp.StatusCode)
	}

	got := s.Config()
	if len(got.NTunnel.AllowedHosts) != 1 || got.NTunnel.AllowedHosts[0] != "db.internal.example" {
		t.Fatalf("allowedHosts = %#v", got.NTunnel.AllowedHosts)
	}
	if got.NTunnel.TimeoutSec != 120 || got.NTunnel.ConnectTimeoutSec != 5 || got.NTunnel.SQLiteDir == "" {
		t.Fatalf("ntunnel config = %+v", got.NTunnel)
	}

	// Invalid timeout is rejected with 400.
	cfg.NTunnel.TimeoutSec = -5
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/config", strings.NewReader(mustJSON(t, cfg)))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("admin", "secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid timeout code=%d want 400", resp.StatusCode)
	}

	// Disabled tunnel returns 404.
	off := false
	cfg.NTunnel.TimeoutSec = 120
	cfg.NTunnel.Enabled = &off
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/config", strings.NewReader(mustJSON(t, cfg)))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("admin", "secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable code=%d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/ntunnel_sqlite.php", nil)
	req.SetBasicAuth("admin", "secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled code=%d want 404", resp.StatusCode)
	}

	// Oracle endpoint is disabled together with the other tunnel endpoints.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/ntunnel_ora.php", nil)
	req.SetBasicAuth("admin", "secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("oracle disabled code=%d want 404", resp.StatusCode)
	}
}

func TestNTunnelOracleConnectFailure(t *testing.T) {
	s, ts := newTestServer(t)
	cfg := s.Config()
	cfg.NTunnel.TimeoutSec = 10
	cfg.NTunnel.ConnectTimeoutSec = 1
	cfg.NTunnel.AllowedHosts = []string{"127.0.0.1"}
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/config", strings.NewReader(mustJSON(t, cfg)))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("admin", "secret")
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put config code=%d", resp.StatusCode)
	}

	// A closed port yields a protocol error header with errno 202 and an
	// Oracle-format error message block.
	postReq, err := http.NewRequest(http.MethodPost, ts.URL+"/ntunnel_ora.php", strings.NewReader(url.Values{
		"actn": {"C"}, "host": {"127.0.0.1"}, "port": {"1"}, "login": {"scott"}, "password": {"tiger"}, "db": {"ORCL"},
	}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.SetBasicAuth("admin", "secret")
	resp, err = client.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("oracle connect code=%d", resp.StatusCode)
	}
	if len(body) < 17 {
		t.Fatalf("oracle response too short: %d bytes", len(body))
	}
	if magic := binary.BigEndian.Uint32(body[0:4]); magic != 1111 {
		t.Fatalf("oracle magic=%d", magic)
	}
	if version := binary.BigEndian.Uint16(body[4:6]); version != 203 {
		t.Fatalf("oracle version=%d", version)
	}
	if errno := binary.BigEndian.Uint32(body[6:10]); errno == 0 {
		t.Fatalf("oracle errno=0, expected failure")
	}
	msgLen := int(body[16])
	if msgLen == 0 || 17+msgLen > len(body) {
		t.Fatalf("oracle error message block invalid: len=%d body=%d", msgLen, len(body))
	}
	if msg := string(body[17 : 17+msgLen]); msg == "" {
		t.Fatal("oracle error message is empty")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
