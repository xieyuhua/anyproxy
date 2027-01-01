// Package proxies 汇总各代理协议实现。本文件通过空白导入（_ import）各协议
// 子包，借助它们的 init() 调用 anyproxy.Register 完成 scheme 注册；
// 只要导入本包即启用全部内置协议（http、socks4/4a、socks5/5h、ssh、shadowsocks/ss）。
package proxies

import (
	_ "github.com/wzshiming/anyproxy/pkg/proxies/httpproxy"
	_ "github.com/wzshiming/anyproxy/pkg/proxies/shadowsocks"
	_ "github.com/wzshiming/anyproxy/pkg/proxies/socks4"
	_ "github.com/wzshiming/anyproxy/pkg/proxies/socks5"
	_ "github.com/wzshiming/anyproxy/pkg/proxies/sshproxy"
)
