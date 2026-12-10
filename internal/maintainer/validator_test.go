package maintainer

import (
	"testing"

	"ipproxy/internal/pool"
)

func TestClassifyAnonymity(t *testing.T) {
	const realIP = "112.10.228.246"
	const exitIP = "8.8.8.8"
	// 边缘(fly.io)给每个请求追加的恒定 Via 与随客户端变化的 XFF
	base := map[string]string{
		"host": "httpbingo.org", "user-agent": "ua", "accept": "*/*",
		"via": "2 fly.io, 2 fly.io", "x-forwarded-for": realIP + ", 66.241.1.1",
		"x-forwarded-proto": "https",
	}
	eliteProxied := map[string]string{
		"host": "httpbingo.org", "user-agent": "ua", "accept": "*/*",
		"via": "2 fly.io, 2 fly.io", "x-forwarded-for": exitIP + ", 66.241.1.1",
		"x-forwarded-proto": "https",
	}
	cases := []struct {
		name          string
		proxied, base map[string]string
		realIP        string
		want          string
	}{
		{"边缘追加XFF/Via的高匿→高匿", eliteProxied, base, realIP, pool.AnonElite},
		{"空→高匿", map[string]string{}, map[string]string{}, realIP, pool.AnonElite},
		{"XFF含真实IP→透明", map[string]string{"x-forwarded-for": realIP + ", " + exitIP}, base, realIP, pool.AnonTransparent},
		{"X-Real-IP含真实IP→透明", map[string]string{"x-real-ip": realIP}, base, realIP, pool.AnonTransparent},
		{"Forwarded含真实IP→透明", map[string]string{"forwarded": "for=" + realIP}, base, realIP, pool.AnonTransparent},
		{"Via注入→普匿", map[string]string{"via": "1.1 evil, 2 fly.io, 2 fly.io", "x-forwarded-for": exitIP + ", 66.241.1.1"}, base, realIP, pool.AnonAnonymous},
		{"XFF注入客户端侧跳→透明", map[string]string{"via": "2 fly.io, 2 fly.io", "x-forwarded-for": "9.9.9.9, " + exitIP + ", 66.241.1.1"}, base, realIP, pool.AnonTransparent},
		{"新增Proxy-Connection→普匿", map[string]string{"proxy-connection": "keep-alive"}, base, realIP, pool.AnonAnonymous},
		{"新增XFF客户端侧跳→透明(保守)", map[string]string{"x-forwarded-for": "9.9.9.9"}, map[string]string{}, realIP, pool.AnonTransparent},
		{"真实IP未知+新增XFF→保守透明", map[string]string{"x-forwarded-for": "1.2.3.4"}, map[string]string{}, "", pool.AnonTransparent},
		{"多出口NAT首跳不同跳数同→高匿", map[string]string{"via": "2 fly.io, 2 fly.io", "x-forwarded-for": "129.227.150.140, 66.241.1.1"}, base, realIP, pool.AnonElite},
		{"无关头→高匿", map[string]string{"x-request-id": "abc"}, base, realIP, pool.AnonElite},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classifyAnonymity(c.proxied, c.base, c.realIP); got != c.want {
				t.Fatalf("got %s, want %s", got, c.want)
			}
		})
	}
}

func TestExtractGeo(t *testing.T) {
	cases := []struct {
		name                     string
		body                     string
		country, province, city  string
	}{
		{"ipip中国", `{"ret":"ok","data":{"ip":"112.10.228.246","location":["中国","浙江","杭州","","移动"]}}`, "中国", "浙江", "杭州"},
		{"ipip外国", `{"ret":"ok","data":{"ip":"8.8.8.8","location":["美国","加利福尼亚","洛杉矶","",""]}}`, "美国", "加利福尼亚", "洛杉矶"},
		{"ipip直辖市", `{"ret":"ok","data":{"location":["中国","北京","北京","","联通"]}}`, "中国", "北京", "北京"},
		{"httpbin无归属地", `{"origin":"1.2.3.4"}`, "", "", ""},
		{"ret非ok", `{"ret":"err","data":{"location":["中国","浙江","杭州"]}}`, "", "", ""},
		{"坏JSON", `not json`, "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			co, pr, ci := extractGeo(c.body)
			if co != c.country || pr != c.province || ci != c.city {
				t.Fatalf("got %s/%s/%s, want %s/%s/%s", co, pr, ci, c.country, c.province, c.city)
			}
		})
	}
}

func TestParseEchoHeaders(t *testing.T) {
	body := []byte(`{"headers":{"Host":"httpbin.org","User-Agent":"ua","X-Forwarded-For":"1.2.3.4","X-Amzn-Trace-Id":"Root=1"}}`)
	h, err := parseEchoHeaders(body)
	if err != nil {
		t.Fatal(err)
	}
	if h["x-forwarded-for"] != "1.2.3.4" || h["host"] != "httpbin.org" {
		t.Fatalf("bad parse: %+v", h)
	}
	if _, err := parseEchoHeaders([]byte(`{"foo":1}`)); err == nil {
		t.Fatal("expected error for missing headers field")
	}
}
