package forward

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/config"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func dialEchoOnce(t *testing.T, addr, msg string) bool {
	t.Helper()
	var conn net.Conn
	var err error
	for i := 0; i < 30; i++ {
		conn, err = net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(msg)); err != nil {
		return false
	}
	buf := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false
	}
	return string(buf) == msg
}

func TestFailoverDrainsDeadTarget(t *testing.T) {
	good, stopGood := startEcho(t)
	defer stopGood()
	dead := freeAddr(t)

	logs := accesslog.New(100)
	m := NewManager(nil, logs, nil, nil, 300*time.Millisecond)
	defer m.Stop()

	listen := freeAddr(t)
	rule := config.ForwardRule{
		Name:           "failover",
		Listen:         listen,
		Targets:        []string{dead, good},
		Strategy:       "roundrobin",
		FailThreshold:  1,
		FailTimeoutSec: 60,
	}
	if err := m.Apply([]config.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	// Every client connection must still reach the healthy target, even
	// though roundrobin would pick the dead one half of the time.
	for i := 0; i < 4; i++ {
		if !dialEchoOnce(t, listen, "ping") {
			t.Fatalf("connection %d did not reach the healthy target", i)
		}
	}
	stats := m.Stats([]config.ForwardRule{rule})
	if len(stats) != 1 || len(stats[0].TargetStatus) != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	var deadUp, goodUp bool
	for _, ts := range stats[0].TargetStatus {
		if ts.Addr == dead {
			deadUp = ts.Healthy
		}
		if ts.Addr == good {
			goodUp = ts.Healthy
		}
	}
	if deadUp {
		t.Fatal("dead target should be drained after the dial failure")
	}
	if !goodUp {
		t.Fatal("healthy target should stay healthy")
	}
}

func TestHealthCheckRecoversTarget(t *testing.T) {
	// Reserve an address, fail it once, then start an echo server on it.
	addr := freeAddr(t)

	m := NewManager(nil, accesslog.New(10), nil, nil, 200*time.Millisecond)
	defer m.Stop()
	listen := freeAddr(t)
	rule := config.ForwardRule{
		Name:             "recover",
		Listen:           listen,
		Targets:          []string{addr},
		Strategy:         "roundrobin",
		HealthCheck:      true,
		CheckIntervalSec: 1,
		FailThreshold:    1,
		FailTimeoutSec:   1,
	}
	if err := m.Apply([]config.ForwardRule{rule}); err != nil {
		t.Fatal(err)
	}
	// First connection fails because nothing listens yet -> target marked down.
	if dialEchoOnce(t, listen, "x") {
		// It may have succeeded only if the listener was somehow raced; the
		// reserved address is closed so this must fail.
		t.Fatal("expected dial failure while target is down")
	}
	stats := m.Stats([]config.ForwardRule{rule})
	if stats[0].TargetStatus[0].Healthy {
		t.Fatalf("target should be marked down: %+v", stats[0].TargetStatus)
	}
	// Bring the target up; the active health check should recover it within
	// a couple of intervals.
	up, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("could not re-listen on %s: %v", addr, err)
	}
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	defer up.Close()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st := m.Stats([]config.ForwardRule{rule}); st[0].TargetStatus[0].Healthy {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st := m.Stats([]config.ForwardRule{rule}); !st[0].TargetStatus[0].Healthy {
		t.Fatal("active health check did not recover the target")
	}
	if !dialEchoOnce(t, listen, "ok") {
		t.Fatal("connection should reach recovered target")
	}
}
