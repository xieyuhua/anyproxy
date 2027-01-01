package iptables

import (
	"strings"
	"testing"
)

func TestValidateEntry(t *testing.T) {
	valid := []string{"1.2.3.4", "10.0.0.0/8", "2001:db8::1", "2001:db8::/32", " 127.0.0.1 "}
	for _, s := range valid {
		if err := ValidateEntry(s); err != nil {
			t.Errorf("ValidateEntry(%q) = %v, want nil", s, err)
		}
	}
	invalid := []string{"", "   ", "not-an-ip", "10.0.0.0/99", "1.2.3.4/33", "1.2.3.4/-1"}
	for _, s := range invalid {
		if err := ValidateEntry(s); err == nil {
			t.Errorf("ValidateEntry(%q) = nil, want error", s)
		}
	}
}

func TestParseSave(t *testing.T) {
	out := strings.Join([]string{
		"create anyproxy_block hash:net family inet hashsize 1024 maxelem 1048576",
		"add anyproxy_block 1.2.3.4",
		"add anyproxy_block 10.0.0.0/8 timeout 300",
		"",
	}, "\n")
	got := parseSave(out)
	if len(got) != 2 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	if got[0].Entry != "1.2.3.4" || got[0].Timeout != 0 {
		t.Fatalf("entry0 = %+v", got[0])
	}
	if got[1].Entry != "10.0.0.0/8" || got[1].Timeout != 300 {
		t.Fatalf("entry1 = %+v", got[1])
	}
}

func TestListBlockedUnavailableOrEmpty(t *testing.T) {
	m := New(2323)
	entries, err := m.ListBlocked()
	if err != nil {
		t.Skipf("iptables/ipset unavailable: %v", err)
	}
	_ = entries
}

func TestNewDedupPorts(t *testing.T) {
	m := New(2323, 0, -1, 2323, 8080)
	if len(m.ports) != 2 {
		t.Fatalf("ports=%v", m.ports)
	}
}
