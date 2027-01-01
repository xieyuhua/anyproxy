package forward

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/config"
)

func startEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func TestIPMatcher(t *testing.T) {
	m, err := NewIPMatcher([]string{"10.0.0.0/8", "192.168.1.5"}, []string{"10.1.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.1.2.3", false}, // denied
		{"192.168.1.5", true},
		{"192.168.1.6", false},
		{"8.8.8.8", false},
	}
	for _, tc := range tests {
		if got := m.Allowed(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("Allowed(%s)=%v want %v", tc.ip, got, tc.want)
		}
	}
	// Empty whitelist allows everything.
	empty, _ := NewIPMatcher(nil, nil)
	if !empty.Allowed(net.ParseIP("1.2.3.4")) {
		t.Fatal("empty matcher should allow")
	}
	// Deny still applies with empty allow list.
	denyOnly, _ := NewIPMatcher(nil, []string{"1.2.3.4"})
	if denyOnly.Allowed(net.ParseIP("1.2.3.4")) {
		t.Fatal("deny list should block")
	}
}

func TestNewIPMatcherInvalid(t *testing.T) {
	if _, err := NewIPMatcher([]string{"bogus"}, nil); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, err := NewIPMatcher(nil, []string{"10.0.0.0/99"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestPipeAndForward(t *testing.T) {
	echoAddr, stopEcho := startEcho(t)
	defer stopEcho()

	logs := accesslog.New(100)
	m := NewManager(nil, logs, nil, nil, 2*time.Second)
	defer m.Stop()

	// Pick a free port to listen on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	ln.Close()

	rule := config.ForwardRule{
		Name:     "echo",
		Listen:   listenAddr,
		Targets:  []string{echoAddr},
		Strategy: "roundrobin",
	}
	if err := m.Apply([]config.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	// Wait for listener.
	var conn net.Conn
	for i := 0; i < 50; i++ {
		conn, err = net.DialTimeout("tcp", listenAddr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer conn.Close()
	msg := "hello anyproxy"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: %q", buf)
	}
	conn.Close()

	// Wait for log entry.
	var entries []accesslog.Entry
	for i := 0; i < 100; i++ {
		entries = logs.List(10, 0)
		if len(entries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) == 0 {
		t.Fatal("no access log entry recorded")
	}
	if entries[0].Action != "allow" {
		t.Fatalf("action=%q", entries[0].Action)
	}
	if entries[0].BytesIn != int64(len(msg)) {
		t.Fatalf("bytesIn=%d want %d", entries[0].BytesIn, len(msg))
	}
}

func TestRoundRobinStrategy(t *testing.T) {
	r := &Rule{Strategy: "roundrobin"}
	r.targets = []*target{{addr: "a"}, {addr: "b"}, {addr: "c"}}
	got := []string{}
	for i := 0; i < 6; i++ {
		got = append(got, r.pick("x").addr)
	}
	want := []string{"a", "b", "c", "a", "b", "c"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("roundrobin: got %v want %v", got, want)
		}
	}
}

func TestLeastConnStrategy(t *testing.T) {
	r := &Rule{Strategy: "leastconn"}
	r.targets = []*target{{addr: "a"}, {addr: "b"}}
	r.targets[0].conns.Store(5)
	r.targets[1].conns.Store(1)
	if got := r.pick("x").addr; got != "b" {
		t.Fatalf("leastconn picked %s want b", got)
	}
}

func TestGlobalWhitelistBlocks(t *testing.T) {
	echoAddr, stopEcho := startEcho(t)
	defer stopEcho()

	logs := accesslog.New(100)
	m := NewManager(nil, logs, nil, nil, time.Second)
	defer m.Stop()

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	listenAddr := ln.Addr().String()
	ln.Close()

	// Allow only a different IP.
	matcher, err := NewIPMatcher([]string{"203.0.113.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.SetGlobalMatcher(matcher)

	rule := config.ForwardRule{Listen: listenAddr, Targets: []string{echoAddr}}
	if err := m.Apply([]config.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Server should close the connection immediately.
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected connection to be closed by whitelist")
	}
	conn.Close()
	time.Sleep(50 * time.Millisecond)
	entries := logs.List(10, 0)
	if len(entries) == 0 || entries[0].Action != "deny" {
		t.Fatalf("expected deny log, got %+v", entries)
	}
}
