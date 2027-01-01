package forward

import (
	"net"
	"testing"
)

func TestSplitEntry(t *testing.T) {
	cases := []struct{ in, addr, remark string }{
		{"192.168.1.0/24 公司内网", "192.168.1.0/24", "公司内网"},
		{"10.0.0.5#办公机", "10.0.0.5", "办公机"},
		{"127.0.0.1", "127.0.0.1", ""},
		{"  ::1\t本地 ", "::1", "本地"},
		{"", "", ""},
	}
	for _, c := range cases {
		a, r := SplitEntry(c.in)
		if a != c.addr || r != c.remark {
			t.Errorf("SplitEntry(%q) = (%q,%q) want (%q,%q)", c.in, a, r, c.addr, c.remark)
		}
	}
	// Matcher must ignore remarks.
	m, err := NewIPMatcher([]string{"192.168.1.0/24 公司内网"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Allowed(parseIP("192.168.1.10")) {
		t.Fatal("remark should not break matching")
	}
}

func parseIP(s string) net.IP { return net.ParseIP(s) }
