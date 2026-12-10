package source

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"ipproxy/internal/pool"
)

// ParseManual 解析手动导入文本，每行一个节点，支持：
//
//	ip:port                       → http
//	ip:port:type                  → type ∈ http|https|socks5
//	ip:port:user:pass             → http + 认证
//	ip:port:type:user:pass        → 指定类型 + 认证
//	scheme://[user:pass@]ip:port  → URL 形式
//
// 空行与 # 注释行忽略。
func ParseManual(text string) []pool.RawNode {
	var out []pool.RawNode
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if n, ok := parseLine(line); ok {
			n.Source = "manual"
			out = append(out, n)
		}
	}
	return out
}

func parseLine(line string) (pool.RawNode, bool) {
	if strings.Contains(line, "://") {
		u, err := url.Parse(line)
		if err != nil || u.Host == "" {
			return pool.RawNode{}, false
		}
		t := strings.ToLower(u.Scheme)
		if t == "socks" {
			t = pool.TypeSOCKS5
		}
		if !pool.ValidType(t) {
			return pool.RawNode{}, false
		}
		host, portStr, err := net.SplitHostPort(u.Host)
		if err != nil {
			return pool.RawNode{}, false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return pool.RawNode{}, false
		}
		n := pool.RawNode{IP: host, Port: port, Type: t}
		if u.User != nil {
			n.Username = u.User.Username()
			n.Password, _ = u.User.Password()
		}
		return n, true
	}

	parts := strings.Split(line, ":")
	switch len(parts) {
	case 2, 3, 4, 5:
	default:
		return pool.RawNode{}, false
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil {
		return pool.RawNode{}, false
	}
	n := pool.RawNode{IP: parts[0], Port: port, Type: pool.TypeHTTP}
	switch len(parts) {
	case 3:
		t := strings.ToLower(parts[2])
		if !pool.ValidType(t) {
			return pool.RawNode{}, false
		}
		n.Type = t
	case 4:
		n.Username, n.Password = parts[2], parts[3]
	case 5:
		t := strings.ToLower(parts[2])
		if !pool.ValidType(t) {
			return pool.RawNode{}, false
		}
		n.Type = t
		n.Username, n.Password = parts[3], parts[4]
	}
	return n, true
}
