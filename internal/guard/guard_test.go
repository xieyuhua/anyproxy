package guard

import (
	"net"
	"testing"
)

func TestAcquireRelease(t *testing.T) {
	g, err := New([]string{"127.0.0.1"}, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}
	ok, ip := g.Acquire(addr)
	if !ok {
		t.Fatal("first acquire should succeed")
	}
	if ok, _ := g.Acquire(addr); !ok {
		t.Fatal("second acquire should succeed")
	}
	if ok, _ := g.Acquire(addr); ok {
		t.Fatal("third acquire should hit limit")
	}
	if g.Active() != 2 {
		t.Fatalf("active=%d", g.Active())
	}
	g.Release(ip)
	if g.Active() != 1 {
		t.Fatalf("active after release=%d", g.Active())
	}
	if ok, _ := g.Acquire(addr); !ok {
		t.Fatal("acquire after release should succeed")
	}
}

func TestDeniedIP(t *testing.T) {
	g, err := New([]string{"10.0.0.0/8"}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := g.Acquire(&net.TCPAddr{IP: net.ParseIP("192.168.0.1")}); ok {
		t.Fatal("IP outside whitelist should be denied")
	}
}
