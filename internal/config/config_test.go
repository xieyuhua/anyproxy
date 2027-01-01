package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/wzshiming/anyproxy/internal/auth"
)

func TestNormalizeDefaults(t *testing.T) {
	c := &Config{}
	c.Normalize()
	if c.ProxyURL != ":1080" {
		t.Fatalf("proxyURL = %q", c.ProxyURL)
	}
	if c.Admin.Listen != "0.0.0.0:2323" {
		t.Fatalf("admin listen = %q", c.Admin.Listen)
	}
	if c.Admin.Username != "admin" || !auth.Check(c.Admin.PasswordHash, "admin") {
		t.Fatalf("admin credentials not defaulted: %+v", c.Admin)
	}
	if c.Admin.Password != "" {
		t.Fatalf("plaintext password must not be kept: %+v", c.Admin)
	}
	if c.AccessLogCapacity != 2000 || c.DialTimeoutMs != 5000 {
		t.Fatalf("limits not defaulted: %+v", c)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := Default()
	c.ProxyURL = "u:p@0.0.0.0:1080"
	c.Forwards = []ForwardRule{{
		Name:     "web",
		Listen:   "0.0.0.0:9000",
		Targets:  []string{"127.0.0.1:1080", "127.0.0.1:8081"},
		Strategy: "leastconn",
		Enabled:  BoolPtr(true),
	}}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	got, existed, _, err := Load(path)
	if err != nil || !existed {
		t.Fatalf("load: %v existed=%v", err, existed)
	}
	if got.ProxyURL != c.ProxyURL || len(got.Forwards) != 1 || got.Forwards[0].Strategy != "leastconn" {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if !got.Forwards[0].IsEnabled() {
		t.Fatal("rule should be enabled")
	}
}

func TestLoadMissingReturnsDefault(t *testing.T) {
	got, existed, _, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if existed {
		t.Fatal("should not exist")
	}
	if got.ProxyURL == "" {
		t.Fatal("expected default config")
	}
}

func TestValidateForwardRule(t *testing.T) {
	cases := []struct {
		name string
		rule ForwardRule
		ok   bool
	}{
		{"valid", ForwardRule{Listen: ":9000", Targets: []string{"127.0.0.1:80"}}, true},
		{"missing listen", ForwardRule{Targets: []string{"127.0.0.1:80"}}, false},
		{"no targets", ForwardRule{Listen: ":9000"}, false},
		{"bad target", ForwardRule{Listen: ":9000", Targets: []string{"nohost"}}, false},
		{"bad strategy", ForwardRule{Listen: ":9000", Targets: []string{"127.0.0.1:80"}, Strategy: "weird"}, false},
	}
	for _, tc := range cases {
		err := tc.rule.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestLoadInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Load(path); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestSplitBuildProxyURL(t *testing.T) {
	cases := []struct {
		raw                string
		listen, user, pass string
	}{
		{":1080", ":1080", "", ""},
		{"0.0.0.0:1080", "0.0.0.0:1080", "", ""},
		{"u:p@0.0.0.0:1080", "0.0.0.0:1080", "u", "p"},
		{"socks5://u:p@0.0.0.0:1080", "0.0.0.0:1080", "u", "p"},
		{"user@0.0.0.0:1080", "0.0.0.0:1080", "user", ""},
		{"aes-256-gcm:secret@0.0.0.0:1080", "0.0.0.0:1080", "aes-256-gcm", "secret"},
	}
	for _, c := range cases {
		listen, user, pass := SplitProxyURL(c.raw)
		if listen != c.listen || user != c.user || pass != c.pass {
			t.Errorf("SplitProxyURL(%q) = (%q,%q,%q) want (%q,%q,%q)", c.raw, listen, user, pass, c.listen, c.user, c.pass)
		}
	}
	// Round-trip.
	got := BuildProxyURL("0.0.0.0:1080", "alice", "secret")
	if got != "alice:secret@0.0.0.0:1080" {
		t.Errorf("BuildProxyURL = %q", got)
	}
	if got := BuildProxyURL("0.0.0.0:1080", "", ""); got != "0.0.0.0:1080" {
		t.Errorf("no-auth BuildProxyURL = %q", got)
	}
	if got := BuildProxyURL("0.0.0.0:1080", "bob", ""); got != "bob@0.0.0.0:1080" {
		t.Errorf("user-only BuildProxyURL = %q", got)
	}
}

func TestNTunnelDefaultsAndRoundTrip(t *testing.T) {
	c := &Config{}
	c.Normalize()
	if c.NTunnel.TimeoutSec != 600 || c.NTunnel.ConnectTimeoutSec != 15 {
		t.Fatalf("ntunnel defaults = %+v", c.NTunnel)
	}
	if !c.NTunnel.IsEnabled() {
		t.Fatal("ntunnel should default to enabled")
	}

	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Default()
	cfg.NTunnel.Enabled = BoolPtr(false)
	cfg.NTunnel.AllowedHosts = []string{" 127.0.0.1 ", "", "*.db.local"}
	cfg.NTunnel.SQLiteDir = " data "
	cfg.NTunnel.TimeoutSec = 120
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, existed, _, err := Load(path)
	if err != nil || !existed {
		t.Fatalf("load: %v existed=%v", err, existed)
	}
	if got.NTunnel.IsEnabled() {
		t.Fatal("ntunnel enabled should round-trip as false")
	}
	if len(got.NTunnel.AllowedHosts) != 2 || got.NTunnel.AllowedHosts[0] != "127.0.0.1" || got.NTunnel.AllowedHosts[1] != "*.db.local" {
		t.Fatalf("allowedHosts = %#v", got.NTunnel.AllowedHosts)
	}
	if got.NTunnel.SQLiteDir != "data" || got.NTunnel.TimeoutSec != 120 || got.NTunnel.ConnectTimeoutSec != 15 {
		t.Fatalf("ntunnel roundtrip = %+v", got.NTunnel)
	}

	// Sanitized must deep-copy AllowedHosts.
	san := got.Sanitized()
	san.NTunnel.AllowedHosts[0] = "mutated"
	if got.NTunnel.AllowedHosts[0] != "127.0.0.1" {
		t.Fatal("Sanitized did not deep-copy NTunnel.AllowedHosts")
	}
}

func TestNTunnelValidate(t *testing.T) {
	cases := []struct {
		name string
		cfg  NTunnelConfig
		ok   bool
	}{
		{"empty", NTunnelConfig{}, true},
		{"ip", NTunnelConfig{AllowedHosts: []string{"127.0.0.1"}}, true},
		{"cidr", NTunnelConfig{AllowedHosts: []string{"10.0.0.0/8"}}, true},
		{"host", NTunnelConfig{AllowedHosts: []string{"db.internal.example"}}, true},
		{"wildcard", NTunnelConfig{AllowedHosts: []string{"*.example.com"}}, true},
		{"star", NTunnelConfig{AllowedHosts: []string{"*"}}, true},
		{"host with port", NTunnelConfig{AllowedHosts: []string{"db.local:3306"}}, false},
		{"bad cidr", NTunnelConfig{AllowedHosts: []string{"10.0.0.0/99"}}, false},
		{"bad wildcard", NTunnelConfig{AllowedHosts: []string{"*."}}, false},
		{"negative timeout", NTunnelConfig{TimeoutSec: -1}, false},
		{"negative connect timeout", NTunnelConfig{ConnectTimeoutSec: -1}, false},
	}
	for _, tc := range cases {
		err := tc.cfg.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestNTunnelHostAllowed(t *testing.T) {
	cases := []struct {
		allowed []string
		host    string
		want    bool
	}{
		{nil, "anything", true},
		{[]string{"*"}, "anything", true},
		{[]string{"127.0.0.1"}, "127.0.0.1", true},
		{[]string{"127.0.0.1"}, "127.0.0.2", false},
		{[]string{"10.0.0.0/8"}, "10.1.2.3", true},
		{[]string{"10.0.0.0/8"}, "192.168.1.1", false},
		{[]string{"db.local"}, "DB.LOCAL", true},
		{[]string{"db.local."}, "db.local", true},
		{[]string{"*.example.com"}, "db.example.com", true},
		{[]string{"*.example.com"}, "a.b.example.com", true},
		{[]string{"*.example.com"}, "example.com", true},
		{[]string{"*.example.com"}, "notexample.com", false},
		{[]string{"::1"}, "::1", true},
		{[]string{"::1"}, "[::1]", true},
		{[]string{"127.0.0.1"}, "", false},
	}
	for _, tc := range cases {
		got := NTunnelConfig{AllowedHosts: tc.allowed}.HostAllowed(tc.host)
		if got != tc.want {
			t.Errorf("HostAllowed(%v, %q) = %v want %v", tc.allowed, tc.host, got, tc.want)
		}
	}
}

func TestNTunnelCheckSQLitePath(t *testing.T) {
	dir := t.TempDir()
	cfg := NTunnelConfig{SQLiteDir: dir}
	if err := cfg.CheckSQLitePath(filepath.Join(dir, "app.db")); err != nil {
		t.Fatalf("inside dir rejected: %v", err)
	}
	if err := cfg.CheckSQLitePath(filepath.Join(dir, "sub", "app.db")); err != nil {
		t.Fatalf("nested path rejected: %v", err)
	}
	if err := cfg.CheckSQLitePath(filepath.Join(dir, "..", "escape.db")); err == nil {
		t.Fatal("path escaping sqliteDir should be rejected")
	}
	if err := cfg.CheckSQLitePath(filepath.Join(filepath.Dir(dir), "sibling", "app.db")); err == nil {
		t.Fatal("sibling directory should be rejected")
	}
	// Empty SQLiteDir allows everything.
	if err := (NTunnelConfig{}).CheckSQLitePath("anywhere.db"); err != nil {
		t.Fatalf("empty sqliteDir should allow all: %v", err)
	}
}

func TestValidatePortLimitsInConfig(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("default config should validate: %v", err)
	}
	c.PortLimits = []PortLimit{{Port: 80, Protocol: "tcp", Mode: "rate", Rate: 10, Action: "drop"}}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid port limit rejected: %v", err)
	}
	// Invalid rules must be rejected by Config.Validate, not only by the
	// /api/portlimits endpoint.
	c.PortLimits = []PortLimit{{Port: 0, Protocol: "tcp", Mode: "rate", Rate: 10, Action: "drop"}}
	if err := c.Validate(); err == nil {
		t.Fatal("invalid PortLimits port should be rejected by Config.Validate")
	}
	c.PortLimits = []PortLimit{{Port: 80, Protocol: "tcp", Mode: "bogus", Rate: 10, Action: "drop"}}
	if err := c.Validate(); err == nil {
		t.Fatal("invalid PortLimits mode should be rejected by Config.Validate")
	}
}
