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
