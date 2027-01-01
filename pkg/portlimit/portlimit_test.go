package portlimit

import (
	"testing"

	"github.com/wzshiming/anyproxy/internal/config"
)

func TestTableResolution(t *testing.T) {
	tbl := New(100, []config.PortRateLimit{
		{Listen: "1080", RateLimitKBps: 500},
		{Listen: "0.0.0.0:9000", RateLimitKBps: 2048},
		{Listen: "127.0.0.1:9001", RateLimitKBps: 0},
	})
	if got := tbl.ForPort("1080"); got != 500 {
		t.Fatalf("1080 = %d", got)
	}
	if got := tbl.ForPort("9000"); got != 2048 {
		t.Fatalf("9000 = %d", got)
	}
	if got := tbl.ForPort("9001"); got != 0 {
		t.Fatalf("9001 = %d (explicit unlimited)", got)
	}
	if !tbl.HasPort("9001") {
		t.Fatal("9001 should be an explicit rule")
	}
	if got := tbl.ForPort("8080"); got != 100 {
		t.Fatalf("8080 = %d (global fallback)", got)
	}
}

func TestPortExtraction(t *testing.T) {
	cases := map[string]string{
		"1080":           "1080",
		":1080":          "1080",
		"0.0.0.0:9000":   "9000",
		"127.0.0.1:2323": "2323",
		"bad":            "",
	}
	for in, want := range cases {
		if got := Port(in); got != want {
			t.Errorf("Port(%q)=%q want %q", in, got, want)
		}
	}
}
