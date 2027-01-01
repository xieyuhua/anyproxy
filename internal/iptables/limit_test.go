package iptables

import (
	"strings"
	"testing"

	"github.com/wzshiming/anyproxy/internal/config"
)

func TestRenderLimitRules(t *testing.T) {
	rate := config.PortLimit{Name: "web", Protocol: "tcp", Port: 9000, Mode: "rate", Rate: 100, Action: "drop"}
	lines := RenderLimitRules(rate)
	if len(lines) != 2 {
		t.Fatalf("rate mode should render 2 lines, got %v", lines)
	}
	if !strings.Contains(lines[0], "-m limit --limit 100/sec --limit-burst 200 -j RETURN") {
		t.Errorf("line0=%q", lines[0])
	}
	if !strings.Contains(lines[1], "--dport 9000 -j DROP") {
		t.Errorf("line1=%q", lines[1])
	}

	hl := config.PortLimit{Protocol: "tcp", Port: 1080, Mode: "hashlimit", Rate: 50, Burst: 30, Action: "reject"}
	lines = RenderLimitRules(hl)
	if len(lines) != 1 || !strings.Contains(lines[0], "--hashlimit-above 50/sec --hashlimit-burst 30 --hashlimit-mode srcip") ||
		!strings.Contains(lines[0], "-j REJECT") {
		t.Errorf("hashlimit lines=%v", lines)
	}

	cl := config.PortLimit{Protocol: "udp", Port: 53, Mode: "connlimit", ConnLimit: 8, Action: "drop"}
	lines = RenderLimitRules(cl)
	if len(lines) != 1 || !strings.Contains(lines[0], "--connlimit-above 8 --connlimit-mask 32 -j DROP") ||
		!strings.Contains(lines[0], "-p udp --dport 53") {
		t.Errorf("connlimit lines=%v", lines)
	}
}

func TestRenderLimitScript(t *testing.T) {
	list := []config.PortLimit{
		{Name: "web", Protocol: "tcp", Port: 8080, Mode: "rate", Rate: 10, Enabled: true},
		{Name: "off", Protocol: "tcp", Port: 8081, Mode: "rate", Rate: 10, Enabled: false},
	}
	script := RenderLimitScript(list, true)
	if !strings.Contains(script, ":"+LimitChain+" - [0:0]") {
		t.Fatalf("missing chain header: %s", script)
	}
	if !strings.Contains(script, "-A INPUT -j "+LimitChain) {
		t.Fatalf("missing jump: %s", script)
	}
	if !strings.Contains(script, "--dport 8080") || strings.Contains(script, "--dport 8081") {
		t.Fatalf("enabled filter wrong: %s", script)
	}
}

func TestValidatePortLimits(t *testing.T) {
	ok := []config.PortLimit{
		{Protocol: "tcp", Port: 80, Mode: "rate", Rate: 100},
		{Protocol: "tcp", Port: 443, Mode: "hashlimit", Rate: 50},
		{Protocol: "udp", Port: 53, Mode: "connlimit", ConnLimit: 5},
	}
	if err := config.ValidatePortLimits(ok); err != nil {
		t.Fatalf("valid rules rejected: %v", err)
	}
	bad := []config.PortLimit{
		{Protocol: "tcp", Port: 0, Mode: "rate", Rate: 1},
		{Protocol: "tcp", Port: 80, Mode: "rate", Rate: 0},
		{Protocol: "tcp", Port: 80, Mode: "unknown"},
		{Protocol: "tcp", Port: 80, Mode: "rate", Rate: 1, Action: "allow"},
	}
	for i, r := range bad {
		if err := config.ValidatePortLimits([]config.PortLimit{r}); err == nil {
			t.Errorf("bad[%d] accepted: %+v", i, r)
		}
	}
	dup := []config.PortLimit{
		{Protocol: "tcp", Port: 80, Mode: "rate", Rate: 1},
		{Protocol: "tcp", Port: 80, Mode: "rate", Rate: 2},
	}
	if err := config.ValidatePortLimits(dup); err == nil {
		t.Fatal("duplicate port/proto should fail")
	}
}
