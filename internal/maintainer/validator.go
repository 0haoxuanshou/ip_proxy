package maintainer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
	"ipproxy/internal/proxy"
)

// Validator 通过被测代理发起真实中继请求来验证节点（不是 ping 端口）。
// 配置经 live 快照读取，支持页面热更新。
type Validator struct {
	live  *config.Live
	store *pool.Store
	log   *slog.Logger

	mu       sync.Mutex
	realIP   string // 本机真实公网 IP（直连回显服务获取，10min 缓存）
	realIPAt time.Time
	baseline map[string]baselineEntry // 匿名度探测 URL → 直连头基线
}

type baselineEntry struct {
	headers map[string]string
	at      time.Time
}

func NewValidator(live *config.Live, store *pool.Store, log *slog.Logger) *Validator {
	return &Validator{live: live, store: store, log: log, baseline: map[string]baselineEntry{}}
}

func (v *Validator) vcfg() config.ValidatorConfig {
	return v.live.Get().Maintainer.Validator
}

var ipv4Re = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

// realIPHeaderNames 携带真实客户端 IP 的头 → 出现且含真实 IP 即透明。
var realIPHeaderNames = map[string]bool{
	"x-forwarded-for": true, "x-real-ip": true, "client-ip": true,
	"x-client-ip": true, "true-client-ip": true, "x-originating-ip": true,
	"x-remote-ip": true, "x-remote-addr": true, "forwarded": true,
}

// proxyIndicatorNames 暴露"走了代理"这一事实的头 → 普匿。
var proxyIndicatorNames = map[string]bool{
	"via": true, "proxy-connection": true, "x-proxy-id": true,
	"x-bluecoat-via": true, "x-forwarded-proto": true,
	"x-forwarded-host": true, "x-forwarded-server": true,
}

// 基线获取失败时的兜底：我们自己发的标准头 + 已知目标基础设施头不算代理痕迹。
var nonProxyHeaders = map[string]bool{
	"host": true, "user-agent": true, "accept": true, "accept-encoding": true,
	"connection": true, "x-amzn-trace-id": true,
}

func (v *Validator) ValidateNode(ctx context.Context, n *pool.Node) pool.CheckResult {
	c := v.vcfg()
	start := time.Now()
	var lastReason string
	for _, cu := range c.CheckURLs {
		ok, info, reason := v.checkOne(ctx, n, cu)
		if ok {
			res := pool.CheckResult{OK: true, ExitIP: info.exitIP, LatencyMS: time.Since(start).Milliseconds(),
				Country: info.country, Province: info.province, City: info.city}
			level := v.anonymityLevel(ctx, n)
			res.Anonymity = level
			res.Transparent = level == pool.AnonTransparent
			if res.Transparent && c.RejectTransparent {
				res.OK = false
				res.Reason = "transparent proxy (leaks real client IP)"
			}
			return res
		}
		lastReason = reason
	}
	return pool.CheckResult{OK: false, Reason: lastReason}
}

// probe 经节点隧道向 rawURL 发 GET，返回状态码与响应体（≤8KB）。
func (v *Validator) probe(ctx context.Context, n *pool.Node, rawURL string) (int, string, error) {
	c := v.vcfg()
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, "", err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(host, port)
	conn, err := proxy.DialUpstream(ctx, n, target, c.Timeout.Duration)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.Timeout.Duration))

	if u.Scheme == "https" {
		// 验证探测只关心可中继性，不校验目标证书
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return 0, "", err
		}
		conn = tlsConn
	}

	path := u.RequestURI()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUser-Agent: " + c.UserAgent +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return 0, "", err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(body), nil
}

// checkInfo 验证通过时从回显响应提取的信息。
type checkInfo struct {
	exitIP, country, province, city string
}

func (v *Validator) checkOne(ctx context.Context, n *pool.Node, cu config.CheckURL) (bool, checkInfo, string) {
	status, body, err := v.probe(ctx, n, cu.URL)
	if err != nil {
		return false, checkInfo{}, err.Error()
	}
	expect := cu.ExpectStatus
	if expect == 0 {
		expect = 200
	}
	if status != expect {
		return false, checkInfo{}, fmt.Sprintf("check url got status %d, want %d", status, expect)
	}
	if cu.ExpectContains != "" && !strings.Contains(body, cu.ExpectContains) {
		return false, checkInfo{}, "check url body missing expected content"
	}
	info := checkInfo{exitIP: extractIP(body)}
	info.country, info.province, info.city = extractGeo(body)
	return true, info, ""
}

// extractGeo 解析 ipip 风格回显附带的归属地：
// {"ret":"ok","data":{"ip":"...","location":["中国","浙江","杭州","","移动"]}}
// 其他回显服务（如 httpbin）无归属地，返回空。
func extractGeo(body string) (country, province, city string) {
	var j struct {
		Ret  string `json:"ret"`
		Data struct {
			Location []string `json:"location"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &j); err != nil || j.Ret != "ok" {
		return "", "", ""
	}
	loc := j.Data.Location
	if len(loc) > 0 {
		country = loc[0]
	}
	if len(loc) > 1 {
		province = loc[1]
	}
	if len(loc) > 2 {
		city = loc[2]
	}
	return country, province, city
}

func extractIP(body string) string {
	var j struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(body), &j); err == nil && j.IP != "" {
		return j.IP
	}
	return ipv4Re.FindString(body)
}

// ExitIP 经指定节点实际出网一次，返回当前出口 IP（Admin 自检用）。
func (v *Validator) ExitIP(ctx context.Context, n *pool.Node) (string, error) {
	var lastErr error
	for _, cu := range v.vcfg().CheckURLs {
		status, body, err := v.probe(ctx, n, cu.URL)
		if err != nil {
			lastErr = err
			continue
		}
		if status == 200 {
			if ip := extractIP(body); ip != "" {
				return ip, nil
			}
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no check url returned an identifiable exit ip")
	}
	return "", lastErr
}

// ---- 匿名度三级检测：高匿 elite / 普匿 anonymous / 透明 transparent ----
//
// 关键：必须走明文 HTTP 探测。HTTPS 隧道内代理无法注入头，什么都测不出来。
// http/https 节点用绝对 URI 正向代理转发（代理可见明文）；socks5 节点隧道后明文请求。
// 用"直连基线差分"排除目标自身基础设施加的头（如 httpbin 的 X-Amzn-Trace-Id）。

const anonCacheTTL = 10 * time.Minute

// fetchHeaders 经节点（n==nil 表示直连）请求头部回显服务，返回目标收到的头。
func (v *Validator) fetchHeaders(ctx context.Context, n *pool.Node, rawURL string) (map[string]string, error) {
	c := v.vcfg()
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(host, port)

	var conn net.Conn
	requestURI := u.RequestURI()
	switch {
	case n == nil:
		conn, err = (&net.Dialer{Timeout: c.Timeout.Duration}).DialContext(ctx, "tcp", target)
	case n.Type == pool.TypeHTTP || n.Type == pool.TypeHTTPS:
		conn, err = proxy.DialPlain(ctx, n, c.Timeout.Duration)
		requestURI = rawURL // 绝对 URI：让 http 代理看到明文请求，才有机会注入头
	default:
		conn, err = proxy.DialUpstream(ctx, n, target, c.Timeout.Duration)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(c.Timeout.Duration))
	if u.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tlsConn
	}
	req := "GET " + requestURI + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUser-Agent: " + c.UserAgent +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("anonymity echo got status %d", resp.StatusCode)
	}
	return parseEchoHeaders(body)
}

// parseEchoHeaders 解析 httpbin 风格 {"headers":{"Name":"value"}} 回显。
func parseEchoHeaders(body []byte) (map[string]string, error) {
	var j struct {
		Headers map[string]any `json:"headers"`
	}
	if err := json.Unmarshal(body, &j); err != nil {
		return nil, err
	}
	if j.Headers == nil {
		return nil, fmt.Errorf("echo response has no headers field")
	}
	out := make(map[string]string, len(j.Headers))
	for k, val := range j.Headers {
		// httpbingo 等回显为数组形式，join 成逗号串便于 Contains/首跳分析
		if arr, ok := val.([]any); ok {
			parts := make([]string, len(arr))
			for i, e := range arr {
				parts[i] = fmt.Sprint(e)
			}
			out[strings.ToLower(k)] = strings.Join(parts, ", ")
		} else {
			out[strings.ToLower(k)] = fmt.Sprint(val)
		}
	}
	return out, nil
}

// localRealIP 直连回显服务拿本机真实公网 IP（10min 缓存）。
func (v *Validator) localRealIP(ctx context.Context) string {
	v.mu.Lock()
	if v.realIP != "" && time.Since(v.realIPAt) < anonCacheTTL {
		ip := v.realIP
		v.mu.Unlock()
		return ip
	}
	v.mu.Unlock()

	c := v.vcfg()
	client := &http.Client{Timeout: c.Timeout.Duration}
	ip := ""
	for _, cu := range c.CheckURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cu.URL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", c.UserAgent)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		if resp.StatusCode == 200 {
			if found := extractIP(string(body)); found != "" {
				ip = found
				break
			}
		}
	}
	v.mu.Lock()
	v.realIP, v.realIPAt = ip, time.Now()
	v.mu.Unlock()
	return ip
}

// baselineHeaders 直连匿名度探测 URL 的头基线（10min 缓存），用于差分。
func (v *Validator) baselineHeaders(ctx context.Context, rawURL string) map[string]string {
	v.mu.Lock()
	if e, ok := v.baseline[rawURL]; ok && time.Since(e.at) < anonCacheTTL {
		h := e.headers
		v.mu.Unlock()
		return h
	}
	v.mu.Unlock()
	h, err := v.fetchHeaders(ctx, nil, rawURL)
	if err != nil {
		v.log.Debug("anonymity baseline fetch failed, using fallback", "err", err)
		return nil
	}
	v.mu.Lock()
	v.baseline[rawURL] = baselineEntry{headers: h, at: time.Now()}
	v.mu.Unlock()
	return h
}

// classifyAnonymity 分类逻辑 v3（2026-12-10 修复"只打高匿"）。
// 背景坑：httpbin.org 剥离 Via/XFF（永远测不出）；httpbingo.org 忠实回显但 fly.io
// 边缘给每个请求追加 Via/XFF（按头名差分抵消、按值差分误判）；本机 ISP 多出口 NAT
// （每连接出口 IP 不同，首跳比对误判）。故采用跳数差分：
//   - 透明：泄漏类头值含真实 IP；或 XFF 跳数 > 直连基线跳数（=注入了客户端侧跳，
//     边缘只追加代理出口跳，跳数恒定；保守起见任何客户端侧注入都视同透明）
//   - 普匿：Via 值相对基线变化（边缘 Via 恒定）/ 新增代理痕迹头 / 新增泄漏类头
//   - 其余高匿
func classifyAnonymity(proxied, base map[string]string, realIP string) string {
	hops := func(v string) int {
		if v == "" {
			return 0
		}
		return len(strings.Split(v, ","))
	}
	// 1. 透明：泄漏类头含真实 IP，或 XFF 被注入客户端侧跳
	for k, val := range proxied {
		lk := strings.ToLower(k)
		if !realIPHeaderNames[lk] {
			continue
		}
		if realIP != "" && strings.Contains(val, realIP) {
			return pool.AnonTransparent
		}
		if lk == "x-forwarded-for" && hops(val) > hops(base[lk]) {
			return pool.AnonTransparent
		}
	}
	// 2. 普匿迹象
	for k, val := range proxied {
		lk := strings.ToLower(k)
		bv, inBase := base[lk]
		if lk == "via" {
			if !inBase || bv != val {
				return pool.AnonAnonymous
			}
			continue
		}
		if realIPHeaderNames[lk] {
			if !inBase {
				return pool.AnonAnonymous
			}
			continue
		}
		if proxyIndicatorNames[lk] && !inBase {
			return pool.AnonAnonymous
		}
	}
	// 3. 真实 IP 未知时保守：新增泄漏类头即透明
	if realIP == "" {
		for k := range proxied {
			if realIPHeaderNames[strings.ToLower(k)] {
				if _, ok := base[k]; !ok {
					return pool.AnonTransparent
				}
			}
		}
	}
	return pool.AnonElite
}

// anonymityLevel 完整探测流程；任何环节失败返回 unknown（不定罪）。
func (v *Validator) anonymityLevel(ctx context.Context, n *pool.Node) string {
	u := v.vcfg().AnonymityURL
	if u == "" || u == "off" || u == "disabled" {
		return pool.AnonUnknown
	}
	proxied, err := v.fetchHeaders(ctx, n, u)
	if err != nil {
		v.log.Debug("anonymity probe failed", "node", n.ID, "err", err)
		return pool.AnonUnknown
	}
	realIP := v.localRealIP(ctx)
	base := v.baselineHeaders(ctx, u)
	if base == nil {
		base = map[string]string{}
	}
	return classifyAnonymity(proxied, base, realIP)
}

// RunBatch 并发验证一批节点并落库；失败重试 1 次后才计失败。
func (v *Validator) RunBatch(ctx context.Context, nodes []*pool.Node, concurrency int, availRecheck, unavailRecheck time.Duration) (okCount, failCount int) {
	if concurrency <= 0 {
		concurrency = 50
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, n := range nodes {
		wg.Add(1)
		sem <- struct{}{}
		go func(n *pool.Node) {
			defer wg.Done()
			defer func() { <-sem }()
			res := v.ValidateNode(ctx, n)
			if !res.OK {
				// 重试一次，排除瞬时抖动
				select {
				case <-ctx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
				res = v.ValidateNode(ctx, n)
			}
			if err := v.store.MarkCheckResult(n.ID, res, availRecheck, unavailRecheck); err != nil {
				v.log.Error("mark check result", "node", n.ID, "err", err)
			}
			mu.Lock()
			if res.OK {
				okCount++
			} else {
				failCount++
			}
			mu.Unlock()
			v.log.Debug("validated", "node", n.ID, "addr", n.Addr(), "ok", res.OK, "anonymity", res.Anonymity, "latency_ms", res.LatencyMS, "exit_ip", res.ExitIP, "reason", res.Reason)
		}(n)
	}
	wg.Wait()
	return okCount, failCount
}
