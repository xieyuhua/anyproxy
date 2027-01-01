// Package portlimit resolves per-port connection rate limits from config.
// Rules are keyed by listen port so a limit can differ per listening port.
//
// 包 portlimit 从配置中解析按监听端口生效的单连接限速（单位 KB/s）：规则以
// 监听地址/端口为键，端口规则优先于全局限速，0 表示不限速；上游使用时
// 会把 KB/s 乘以 1024 换算为 ratelimit 所需的字节/秒。
package portlimit

import (
	"sync"

	"github.com/wzshiming/anyproxy/internal/config"
)

// Table is a concurrency-safe map of listen port -> limit (KB/s).
// Table 是并发安全的“监听端口 -> 限速（KB/s）”映射表，同时保存全局
// 默认限速及每次更新递增的代号（gen），供下游判断配置是否变化。
type Table struct {
	mu     sync.RWMutex
	global int
	ports  map[string]int
	gen    uint64
}

// New creates a table from the given config values.
// New 根据全局限速与端口规则创建表；非法监听地址的规则会被忽略。
func New(globalKBps int, rules []config.PortRateLimit) *Table {
	t := &Table{}
	t.Set(globalKBps, rules)
	return t
}

// Set replaces the table contents.
// Set 整体替换表内容并递增 gen：用 ParseListenPort 提取每条规则的端口号
// （支持 ":1080"、"1080"、"0.0.0.0:1080" 等形式）作为键，无法解析的规则
// 直接跳过。交换过程在写锁内完成，保证并发读安全。
func (t *Table) Set(globalKBps int, rules []config.PortRateLimit) {
	next := make(map[string]int, len(rules))
	for _, r := range rules {
		_, port, err := config.ParseListenPort(r.Listen)
		if err != nil {
			continue
		}
		next[port] = r.RateLimitKBps
	}
	t.mu.Lock()
	t.global = globalKBps
	t.ports = next
	t.gen++
	t.mu.Unlock()
}

// Gen returns a generation number that increments on every Set.
// Gen 返回每次 Set 都会自增的版本号（nil 接收者返回 0）。
func (t *Table) Gen() uint64 {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.gen
}

// ForPort returns the effective per-connection limit (KB/s) for a listen
// port. A per-port rule wins over the global limit; 0 means unlimited.
// ForPort 返回某个监听端口的有效单连接限速（KB/s）：存在端口规则时以端口
// 规则为准，否则回退到全局限速；nil 或 0 都表示不限速。
func (t *Table) ForPort(port string) int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if v, ok := t.ports[port]; ok {
		return v
	}
	return t.global
}

// HasPort reports whether an explicit per-port rule exists.
// HasPort 判断该端口是否存在显式的端口级规则（不包括全局默认）。
func (t *Table) HasPort(port string) bool {
	if t == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.ports[port]
	return ok
}

// Port extracts the port part from any listen address.
// Port 从任意监听地址（"127.0.0.1:1080"、"0.0.0.0:80"、":1080"、"1080"）
// 中提取并规范化端口字符串（十进制数字）；解析失败返回空串。
func Port(listen string) string {
	_, port, err := config.ParseListenPort(listen)
	if err != nil {
		return ""
	}
	return port
}
