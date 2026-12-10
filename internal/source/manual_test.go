package source

import "testing"

func TestParseManualFormats(t *testing.T) {
	text := `
# 注释行
1.2.3.4:1080
5.6.7.8:8080:socks5
9.9.9.9:3128:user:pass
10.0.0.1:1080:socks5:u2:p2
socks5://11.0.0.1:1080
http://user:pw@12.0.0.1:8080
 13.0.0.1 : 1080 : SOCKS5
bad-line
14.0.0.1:notaport
`
	nodes := ParseManual(text)
	if len(nodes) != 7 {
		t.Fatalf("parsed %d nodes, want 7: %+v", len(nodes), nodes)
	}
	checks := []struct {
		ip, typ, user, pass string
		port                int
	}{
		{"1.2.3.4", "http", "", "", 1080},
		{"5.6.7.8", "socks5", "", "", 8080},
		{"9.9.9.9", "http", "user", "pass", 3128},
		{"10.0.0.1", "socks5", "u2", "p2", 1080},
		{"11.0.0.1", "socks5", "", "", 1080},
		{"12.0.0.1", "http", "user", "pw", 8080},
		{"13.0.0.1", "socks5", "", "", 1080}, // 空白+大写归一化（store 层再兜底）
	}
	for i, c := range checks {
		n := nodes[i]
		if n.IP != c.ip || n.Port != c.port || n.Type != c.typ || n.Username != c.user || n.Password != c.pass {
			t.Errorf("node[%d] = %+v, want ip=%s port=%d type=%s user=%s pass=%s", i, n, c.ip, c.port, c.typ, c.user, c.pass)
		}
	}
}
