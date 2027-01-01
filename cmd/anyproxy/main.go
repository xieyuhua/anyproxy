package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wzshiming/anyproxy/internal/accesslog"
	"github.com/wzshiming/anyproxy/internal/actives"
	"github.com/wzshiming/anyproxy/internal/admin"
	"github.com/wzshiming/anyproxy/internal/config"
	"github.com/wzshiming/anyproxy/internal/connlog"
	"github.com/wzshiming/anyproxy/internal/forward"
	"github.com/wzshiming/anyproxy/internal/guard"
	"github.com/wzshiming/anyproxy/internal/iptables"
	"github.com/wzshiming/anyproxy/internal/portlimit"
	"github.com/wzshiming/anyproxy/internal/service"
	"github.com/wzshiming/anyproxy/pkg/anyproxy"
	_ "github.com/wzshiming/anyproxy/pkg/pprof"
	_ "github.com/wzshiming/anyproxy/pkg/proxies"
	"github.com/wzshiming/anyproxy/pkg/proxies/shadowsocks"
)

var version = "dev"

var (
	address     string
	configPath  string
	serviceCmd  string
	adminAddr   string
	noAdmin     bool
	showVersion = flag.Bool("version", false, "print version and exit")
)

func init() {
	flag.StringVar(&address, "a", "", "listen on the address (overrides config proxyURL)")
	flag.StringVar(&configPath, "config", config.DefaultPath(), "path to the JSON config file")
	flag.StringVar(&serviceCmd, "service", "", "service management: install | uninstall | run")
	flag.StringVar(&adminAddr, "admin", "", "admin panel listen address (overrides config)")
	flag.BoolVar(&noAdmin, "no-admin", false, "disable the admin panel")
	flag.Parse()
	if *showVersion {
		fmt.Println("anyproxy", version)
		os.Exit(0)
	}
}

func main() {
	logger := log.New(os.Stderr, "[any proxy] ", log.LstdFlags)

	// Service management commands.
	switch serviceCmd {
	case "install":
		if err := service.Install(service.Options{ConfigPath: absPath(configPath)}); err != nil {
			fmt.Fprintln(os.Stderr, "install service failed:", err)
			os.Exit(1)
		}
		fmt.Println("service installed and started")
		return
	case "uninstall":
		if err := service.Uninstall(service.Options{ConfigPath: absPath(configPath)}); err != nil {
			fmt.Fprintln(os.Stderr, "uninstall service failed:", err)
			os.Exit(1)
		}
		fmt.Println("service uninstalled")
		return
	}

	cfg, existed, needsRewrite, err := config.Load(configPath)
	if err != nil {
		logger.Fatal(err)
	}
	if !existed {
		_ = config.Save(configPath, cfg)
		logger.Printf("created default config at %s", configPath)
	}
	if address != "" {
		cfg.ProxyURL = address
	}
	if adminAddr != "" {
		cfg.Admin.Listen = adminAddr
	}
	cfg.Normalize()
	if existed && needsRewrite {
		// Migrate the plaintext admin password to its bcrypt hash on disk.
		if err := config.Save(configPath, cfg); err != nil {
			logger.Printf("failed to persist hashed admin password: %v", err)
		} else {
			logger.Printf("admin password migrated to bcrypt hash in %s", configPath)
		}
	}

	if err := run(cfg, logger); err != nil {
		logger.Fatal(err)
	}
}

func run(cfg *config.Config, logger *log.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logs := accesslog.New(cfg.AccessLogCapacity)
	g, err := guard.New(cfg.Whitelist, cfg.Blocked, cfg.MaxConnsPerIP)
	if err != nil {
		return err
	}

	tracker := actives.New()
	portLimits := portlimit.New(cfg.RateLimitKBps, cfg.PortRateLimits)
	forwarder := forward.NewManager(nil, logs, tracker, logger, time.Duration(cfg.DialTimeoutMs)*time.Millisecond)
	forwarder.SetLimiter(g)
	forwarder.SetGlobalRateLimitKBps(cfg.RateLimitKBps)
	forwarder.SetPortRateLimits(portLimits)
	forwarder.SetGlobalMatcher(mustMatcher(cfg))
	if err := forwarder.Apply(cfg.Forwards); err != nil {
		logger.Printf("warning: some forward rules failed: %v", err)
	}
	defer forwarder.Stop()

	var dialer net.Dialer
	conf := anyproxy.Config{
		Dialer: &dialer,
		Logger: logger,
		WrapConn: connlog.Wrap(connlog.Options{
			Guard:        g,
			Log:          logs,
			Actives:      tracker,
			Listener:     "proxy:" + cfg.ProxyURL,
			PortLimits:   portLimits,
			RateLimitKBs: cfg.RateLimitKBps,
		}),
	}

	// Proxy addresses derived from ProxyURL.
	var addrs []string
	if cfg.ProxyURL != "" {
		addrs = append(addrs,
			"http://"+cfg.ProxyURL,
			"socks4://"+cfg.ProxyURL,
			"socks5://"+cfg.ProxyURL,
			"ssh://"+cfg.ProxyURL,
			"pprof://"+cfg.ProxyURL,
		)
		// Shadowsocks uses its own credentials format (cipher:password),
		// so it is only enabled when ProxyURL carries a valid cipher.
		if u, err := url.Parse("ss://" + cfg.ProxyURL); err == nil && u.User != nil &&
			shadowsocks.ValidateUser(u.User) == nil {
			addrs = append(addrs, "ss://"+cfg.ProxyURL)
		}
	}
	addrs = append(addrs, flag.Args()...)

	svc, err := anyproxy.NewAnyProxy(ctx, addrs, &conf)
	if err != nil {
		return err
	}

	// Shadowsocks UDP relay on the same port, when credentials are valid.
	if cfg.ProxyURL != "" {
		if u, err := url.Parse("ss://" + cfg.ProxyURL); err == nil && u.User != nil &&
			shadowsocks.ValidateUser(u.User) == nil {
			udpConf := conf
			udpConf.Users = []*url.Userinfo{u.User}
			relay, err := shadowsocks.StartUDP(ctx, "ss", u.Host, &udpConf)
			if err != nil {
				logger.Printf("shadowsocks udp relay not started: %v", err)
			} else {
				defer relay.Close()
				logger.Printf("shadowsocks udp relay on %s", cfg.ProxyURL)
			}
		}
	}

	var adminSrv *admin.Server
	if !noAdmin && cfg.Admin.Listen != "" {
		adminSrv = admin.New(admin.Options{
			Config:     cfg,
			ConfigPath: absPath(configPath),
			Forwards:   forwarder,
			Logs:       logs,
			Guard:      g,
			Actives:    tracker,
			PortLimits: portLimits,
			Logger:     logger,
		})
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Printf("listen %s", addrs)
		errCh <- svc.Run(ctx)
	}()
	if adminSrv != nil {
		go func() {
			logger.Printf("admin panel on http://%s", cfg.Admin.Listen)
			errCh <- adminSrv.Run(ctx)
		}()
		// Optionally apply iptables rules if running as root on Linux and a
		// whitelist or blocked list is configured.
		if (len(cfg.Whitelist) > 0 || len(cfg.Blocked) > 0) && iptables.Available() {
			if err := iptables.New(listenPorts(cfg)...).Apply(cfg.Whitelist, cfg.Blocked); err != nil {
				logger.Printf("iptables apply skipped: %v", err)
			}
		}
		// Apply HAProxy-style port limit rules (rate/hashlimit/connlimit).
		if len(cfg.PortLimits) > 0 && iptables.Available() {
			if _, err := iptables.New(listenPorts(cfg)...).ApplyLimits(cfg.PortLimits); err != nil {
				logger.Printf("iptables port limit apply skipped: %v", err)
			}
		}
	}

	select {
	case <-ctx.Done():
		logger.Println("shutting down...")
		ctx2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if adminSrv != nil {
			_ = adminSrv.Shutdown(ctx2)
		}
		return nil
	case err := <-errCh:
		if err != nil && ctx.Err() == nil {
			return err
		}
		return nil
	}
}

func mustMatcher(cfg *config.Config) *forward.IPMatcher {
	m, err := forward.NewIPMatcher(cfg.Whitelist, cfg.Blocked)
	if err != nil {
		return nil
	}
	return m
}

func absPath(p string) string {
	if p == "" {
		return p
	}
	if a, err := os.Getwd(); err == nil {
		return a + string(os.PathSeparator) + p
	}
	return p
}

func listenPorts(cfg *config.Config) []int {
	seen := map[int]bool{}
	var ports []int
	add := func(addr string) {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			return
		}
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err == nil && n > 0 && !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	add(cfg.Admin.Listen)
	add(cfg.ProxyURL)
	for _, f := range cfg.Forwards {
		if f.IsEnabled() {
			add(f.Listen)
		}
	}
	return ports
}
