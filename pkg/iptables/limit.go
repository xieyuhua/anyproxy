package iptables

import (
	"fmt"
	"strings"

	"github.com/wzshiming/anyproxy/internal/config"
)

// LimitChain is the dedicated chain holding port limit rules, mirroring the
// HAProxy admin project's HAPROXY_ADMIN_LIMIT chain. It is hooked from INPUT
// so system rules stay untouched.
//
// LimitChain 是存放端口限流规则的专用链（ANYPROXY_LIMIT），对应 HAProxy
// 管理项目中的 HAPROXY_ADMIN_LIMIT 链；通过 INPUT 顶部跳转接入，不改动
// 系统既有规则。
const LimitChain = "ANYPROXY_LIMIT"

// RenderLimitRules returns the iptables argument lines (without "-A CHAIN")
// for one HAProxy-style port limit rule.
//
//   - rate: global packet rate; unmatched/under-limit packets RETURN, excess
//     is dropped/rejected (two rules, same as HAProxy's `-m limit`).
//   - hashlimit: per-source-IP packet rate.
//   - connlimit: per-source-IP concurrent connection cap.
//
// 返回的每一行是去掉 `-A ANYPROXY_LIMIT` 前缀后的 iptables 参数片段；
// 参数以空格分隔、不含 shell 元字符，可直接 strings.Fields 拆分后作为
// argv 交给 iptables。三种模式的限速语义：
//   - rate（默认）：全局包速率，先放行未超限流量（limit 模块 RETURN），
//     再对超限流量 DROP/REJECT，两条规则对应 HAProxy 的 `-m limit`；
//   - hashlimit：按源 IP 的包速率（hashlimit-mode srcip，命名 anyproxy_<port>_<proto>）；
//   - connlimit：按源 IP 的并发连接数上限（掩码 /32，仅限单主机）。
//
// burst 未配置（<=0）时默认取 rate*2。
func RenderLimitRules(r config.PortLimit) []string {
	config.NormalizePortLimit(&r)
	proto := r.Protocol
	if proto == "" {
		proto = "tcp"
	}
	action := strings.ToUpper(r.Action)
	if action != "REJECT" {
		action = "DROP"
	}
	base := fmt.Sprintf("-p %s --dport %d", proto, r.Port)
	switch r.Mode {
	case "connlimit":
		return []string{fmt.Sprintf("%s -m connlimit --connlimit-above %d --connlimit-mask 32 -j %s",
			base, r.ConnLimit, action)}
	case "hashlimit":
		burst := r.Burst
		if burst <= 0 {
			burst = r.Rate * 2
		}
		return []string{fmt.Sprintf("%s -m hashlimit --hashlimit-above %d/sec --hashlimit-burst %d --hashlimit-mode srcip --hashlimit-name anyproxy_%d_%s -j %s",
			base, r.Rate, burst, r.Port, proto, action)}
	default: // rate
		burst := r.Burst
		if burst <= 0 {
			burst = r.Rate * 2
		}
		return []string{
			fmt.Sprintf("%s -m limit --limit %d/sec --limit-burst %d -j RETURN", base, r.Rate, burst),
			fmt.Sprintf("%s -j %s", base, action),
		}
	}
}

// RenderLimitScript renders all enabled limit rules as an iptables-restore
// script (same format the HAProxy project previews).
// RenderLimitScript 把所有启用的限流规则渲染成 iptables-restore 脚本文本
// （*filter 表、声明 ANYPROXY_LIMIT 链、可选 INPUT 跳转、逐条规则、COMMIT），
// 用于管理界面预览或直接导入；禁用规则会被跳过。
func RenderLimitScript(list []config.PortLimit, includeJump bool) string {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":" + LimitChain + " - [0:0]\n")
	if includeJump {
		b.WriteString("-A INPUT -j " + LimitChain + "\n")
	}
	enabled := 0
	for i := range list {
		r := list[i]
		if !r.Enabled {
			continue
		}
		enabled++
		for _, line := range RenderLimitRules(r) {
			b.WriteString("-A " + LimitChain + " " + line + "\n")
		}
	}
	_ = enabled
	b.WriteString("COMMIT\n")
	return b.String()
}

// ApplyLimits writes the enabled port limit rules into the dedicated
// LimitChain, hooked from INPUT. When no rule is enabled the chain and jump
// are removed. Returns the number of iptables rule lines written.
// ApplyLimits 校验并应用限流配置：先过滤出启用规则，若为空则移除
// ANYPROXY_LIMIT 链及 INPUT 跳转；否则确保链与跳转存在后清空链，再按
// RenderLimitRules 逐条以 `-A ANYPROXY_LIMIT <args...>` 写入，返回实际
// 写入的规则条数。
func (m *Manager) ApplyLimits(list []config.PortLimit) (int, error) {
	if !Available() {
		return 0, ErrUnavailable
	}
	if err := config.ValidatePortLimits(list); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var enabled []config.PortLimit
	for i := range list {
		r := list[i]
		if r.Enabled {
			enabled = append(enabled, r)
		}
	}
	if len(enabled) == 0 {
		return 0, m.removeLimitChainLocked()
	}
	if err := m.ensureLimitChainLocked(); err != nil {
		return 0, err
	}
	if err := run("iptables", "-F", LimitChain); err != nil {
		return 0, err
	}
	count := 0
	for _, r := range enabled {
		for _, line := range RenderLimitRules(r) {
			args := append([]string{"-A", LimitChain}, strings.Fields(line)...)
			if err := run("iptables", args...); err != nil {
				return count, fmt.Errorf("添加限流规则「%s」失败: %w", r.Name, err)
			}
			count++
		}
	}
	return count, nil
}

// ListLimitRules returns the raw iptables -S lines of the limit chain.
// ListLimitRules 返回 ANYPROXY_LIMIT 链的原始 `iptables -S` 行（已去空白）；
// 链不存在时返回空切片而非错误。
func (m *Manager) ListLimitRules() ([]string, error) {
	if !Available() {
		return nil, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out, err := output("iptables", "-S", LimitChain)
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "no chain") || strings.Contains(low, "does not exist") {
			return []string{}, nil
		}
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// ClearLimits removes all port limit rules (chain and jump) without touching
// the block/whitelist chain.
// ClearLimits 清除全部端口限流规则（删除 INPUT 跳转与 ANYPROXY_LIMIT 链），
// 不影响拦截/白名单使用的 ANYPROXY 链。
func (m *Manager) ClearLimits() error {
	if !Available() {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.removeLimitChainLocked()
}

// ensureLimitChainLocked 幂等地创建 ANYPROXY_LIMIT 链，并确保 INPUT 顶部
// 存在 `-j ANYPROXY_LIMIT` 跳转（已存在则跳过）。调用方必须持有 m.mu。
func (m *Manager) ensureLimitChainLocked() error {
	if err := run("iptables", "-N", LimitChain); err != nil {
		if _, e := output("iptables", "-S", LimitChain); e != nil {
			return err
		}
	}
	if _, err := output("iptables", "-C", "INPUT", "-j", LimitChain); err == nil {
		return nil
	}
	return run("iptables", "-I", "INPUT", "1", "-j", LimitChain)
}

// removeLimitChainLocked 循环删除 INPUT 中所有指向 ANYPROXY_LIMIT 的跳转，
// 再 flush 并删除该链；链本身不存在视为成功。调用方必须持有 m.mu。
func (m *Manager) removeLimitChainLocked() error {
	for {
		if err := run("iptables", "-D", "INPUT", "-j", LimitChain); err != nil {
			break
		}
	}
	_ = run("iptables", "-F", LimitChain)
	if err := run("iptables", "-X", LimitChain); err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "no chain") || strings.Contains(low, "does not exist") ||
			strings.Contains(low, "does not exist") {
			return nil
		}
		return err
	}
	return nil
}
