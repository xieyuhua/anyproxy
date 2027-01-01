package proxies_test

import (
	"context"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	_ "github.com/wzshiming/anyproxy/pkg/proxies"
	ssproxy "github.com/wzshiming/anyproxy/pkg/proxies/shadowsocks"
	"github.com/wzshiming/httpproxy"
	"github.com/wzshiming/shadowsocks"
	"github.com/wzshiming/socks4"
	"github.com/wzshiming/socks5"
	"github.com/wzshiming/sshproxy"
)

// startEcho starts a TCP echo server and returns its address.
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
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
	return ln.Addr().String()
}

// startEchoUDP starts a UDP echo server and returns its address.
func startEchoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// startProxy builds and runs an AnyProxy on the returned free port.
func startProxy(t *testing.T, addr string, urls []string, conf *anyproxy.Config) *anyproxy.AnyProxy {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	svc, err := anyproxy.NewAnyProxy(ctx, urls, conf)
	if err != nil {
		t.Fatalf("NewAnyProxy: %v", err)
	}
	go func() { _ = svc.Run(ctx) }()
	// Wait for the listener.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return svc
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy %s did not start", addr)
	return svc
}

func echoRoundTrip(t *testing.T, dial func() (net.Conn, error)) {
	t.Helper()
	conn, err := dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	msg := "hello-anyproxy"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: %q", buf)
	}
}

func TestHTTPProxy(t *testing.T) {
	echo := startEcho(t)
	addr := freePort(t)
	startProxy(t, addr, []string{"http://" + addr}, nil)
	d, err := httpproxy.NewDialer("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundTrip(t, func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", echo) })
}

func TestSOCKS4Proxy(t *testing.T) {
	echo := startEcho(t)
	addr := freePort(t)
	startProxy(t, addr, []string{"socks4a://" + addr}, nil)
	d, err := socks4.NewDialer("socks4a://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundTrip(t, func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", echo) })
}

func TestSOCKS5Proxy(t *testing.T) {
	echo := startEcho(t)
	addr := freePort(t)
	startProxy(t, addr, []string{"socks5://" + addr}, nil)
	d, err := socks5.NewDialer("socks5://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundTrip(t, func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", echo) })
}

func TestSOCKS5Auth(t *testing.T) {
	echo := startEcho(t)
	addr := freePort(t)
	urlAddr := "socks5://u:p@" + addr
	startProxy(t, addr, []string{urlAddr}, nil)

	// Without credentials the connection must fail.
	noAuth, err := socks5.NewDialer("socks5://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := noAuth.DialContext(context.Background(), "tcp", echo); err == nil {
		c.Close()
		t.Fatal("expected auth failure without credentials")
	}
	// With credentials it must work.
	d, err := socks5.NewDialer(urlAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundTrip(t, func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", echo) })
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	echoUDP := startEchoUDP(t)
	addr := freePort(t)
	startProxy(t, addr, []string{"socks5://" + addr}, nil)

	d, err := socks5.NewDialer("socks5://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	// SOCKS5 UDP ASSOCIATE is exposed through the "udp" network. The returned
	// net.Conn behaves like a connected UDP socket to the target.
	conn, err := d.DialContext(context.Background(), "udp", echoUDP)
	if err != nil {
		t.Fatalf("udp associate: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping-udp")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != "ping-udp" {
		t.Fatalf("udp echo mismatch: %q", buf[:n])
	}
}

func TestSSHProxy(t *testing.T) {
	echo := startEcho(t)
	addr := freePort(t)
	startProxy(t, addr, []string{"ssh://" + addr}, nil)
	d, err := sshproxy.NewDialer("ssh://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	echoRoundTrip(t, func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", echo) })
}

func TestShadowsocksTCP(t *testing.T) {
	echo := startEcho(t)
	addr := freePort(t)
	urlAddr := "ss://aes-256-gcm:secret@" + addr
	startProxy(t, addr, []string{urlAddr}, nil)
	d, err := shadowsocks.NewDialer(urlAddr)
	if err != nil {
		t.Fatal(err)
	}
	echoRoundTrip(t, func() (net.Conn, error) { return d.DialContext(context.Background(), "tcp", echo) })
}

func TestShadowsocksUDP(t *testing.T) {
	echoUDP := startEchoUDP(t)
	addr := freePort(t)
	urlAddr := "ss://aes-256-gcm:secret@" + addr
	_, port, _ := net.SplitHostPort(addr)
	u, err := url.Parse(urlAddr)
	if err != nil {
		t.Fatal(err)
	}
	conf := &anyproxy.Config{Users: []*url.Userinfo{u.User}}
	relay, err := ssproxy.StartUDP(context.Background(), "ss", addr, conf)
	if err != nil {
		t.Fatalf("StartUDP: %v", err)
	}
	defer relay.Close()
	_ = port

	pc, err := shadowsocks.NewPacketClient(urlAddr)
	if err != nil {
		t.Fatal(err)
	}
	udp, err := pc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	target, err := net.ResolveUDPAddr("udp", echoUDP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.WriteTo([]byte("ss-udp"), target); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := udp.ReadFrom(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != "ss-udp" {
		t.Fatalf("udp echo mismatch: %q", buf[:n])
	}
}
