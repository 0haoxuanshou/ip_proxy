package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ipproxy/internal/pool"
)

var hopHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

const maxPlainBody = 64 << 20 // 普通 HTTP 转发 body 缓冲上限（用于安全重试）

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.metrics.Requests.Add(1)
	hint, ok := s.authenticate(w, r)
	if !ok {
		s.logAccess(pool.ProxyLog{Client: r.RemoteAddr, Entry: "http", Method: r.Method, Target: r.Host, Err: "auth failed"})
		return
	}
	hint.Client = clientHost(r.RemoteAddr)
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r, hint)
		return
	}
	s.handlePlain(w, r, hint)
}

// authenticate 校验入口 Proxy-Authorization；用户名承载路由指令。
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (Hint, bool) {
	ac := s.live.Get().Proxy.Auth
	if ac.Password == "" {
		return Hint{}, true
	}
	hdr := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(hdr, "Basic ") {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ipproxy"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return Hint{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len("Basic "):]))
	if err != nil {
		http.Error(w, "bad proxy authorization", http.StatusProxyAuthRequired)
		return Hint{}, false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || pass != ac.Password {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ipproxy"`)
		http.Error(w, "bad proxy credentials", http.StatusProxyAuthRequired)
		return Hint{}, false
	}
	return ParseUsername(user), true
}

func (s *Server) handlePlain(w http.ResponseWriter, r *http.Request, hint Hint) {
	start := time.Now()
	le := pool.ProxyLog{Client: r.RemoteAddr, Entry: "http", Method: r.Method}
	if r.URL != nil {
		le.Target = r.URL.Host
	}
	defer func() {
		le.LatencyMS = time.Since(start).Milliseconds()
		s.logAccess(le)
	}()
	if r.URL == nil || !r.URL.IsAbs() || r.URL.Host == "" {
		le.Err = "absolute URI required"
		http.Error(w, "proxy: absolute URI required", http.StatusBadRequest)
		return
	}

	// 缓冲 body 以便拨号阶段失败时安全重试（请求字节尚未发出）
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxPlainBody+1))
		r.Body.Close()
		if err != nil {
			http.Error(w, "proxy: read body failed", http.StatusBadRequest)
			return
		}
		if len(body) > maxPlainBody {
			http.Error(w, "proxy: body too large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Close = true
	stripHopHeaders(outReq.Header)

	pc := s.live.Get().Proxy
	dialTimeout := pc.DialTimeout.Duration
	attempts := pc.Retry + 1
	exclude := map[int64]bool{}

	for i := 0; i < attempts; i++ {
		le.Attempts = i + 1
		node, err := s.sel.Pick(hint, exclude)
		if err != nil {
			le.Err = err.Error()
			s.writePickError(w, err)
			return
		}
		le.NodeID, le.NodeAddr = node.ID, nodeLabel(node)
		s.log.Debug("plain picked node", "node", node.ID, "addr", node.Addr(), "target", r.URL.Host, "hint", hint.Mode)
		outReq.Body = io.NopCloser(bytes.NewReader(body))
		outReq.ContentLength = int64(len(body))

		dialOK := false
		markDial := func(c net.Conn, e error) (net.Conn, error) {
			if e == nil {
				dialOK = true
			}
			return c, e
		}
		var tr *http.Transport
		switch node.Type {
		case pool.TypeHTTP, pool.TypeHTTPS:
			// 标准正向代理级联：Transport 自动向上游发送绝对 URI 请求
			proxyURL := &url.URL{Scheme: node.Type, Host: node.Addr()}
			if node.Username != "" {
				proxyURL.User = url.UserPassword(node.Username, node.Password)
			}
			tr = &http.Transport{
				Proxy: func(*http.Request) (*url.URL, error) { return proxyURL, nil },
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, e := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, network, addr)
					return markDial(c, e)
				},
				// 仅作用于上游代理这一跳的 TLS；目标 HTTPS 走 CONNECT 由客户端自己校验
				TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
				ResponseHeaderTimeout: 30 * time.Second,
				DisableKeepAlives:     true,
			}
		case pool.TypeSOCKS5:
			dialer := TunnelDialer(node, dialTimeout)
			tr = &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, e := dialer(ctx, network, addr)
					return markDial(c, e)
				},
				ResponseHeaderTimeout: 30 * time.Second,
				DisableKeepAlives:     true,
			}
		case pool.TypeDirect:
			// 池空兜底：本机直连目标
			tr = &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, e := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, network, addr)
					return markDial(c, e)
				},
				ResponseHeaderTimeout: 30 * time.Second,
				DisableKeepAlives:     true,
			}
		default:
			http.Error(w, "proxy: bad node type", http.StatusBadGateway)
			return
		}

		client := &http.Client{
			Transport: tr,
			Timeout:   90 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // 重定向原样回给客户端
			},
		}
		resp, err := client.Do(outReq)
		tr.CloseIdleConnections()
		if err != nil {
			if !dialOK {
				// 拨号/握手阶段失败：节点责任，可安全重试
				s.metrics.DialFails.Add(1)
				s.reportFail(node.ID)
				exclude[node.ID] = true
				if i < attempts-1 {
					s.metrics.Retries.Add(1)
					continue
				}
				le.Err = "all upstream dials failed: " + err.Error()
				http.Error(w, "proxy: all upstream dials failed", http.StatusBadGateway)
				return
			}
			// 请求已发出：可能是目标侧问题，不重试、不归责节点
			s.metrics.UpstreamErrors.Add(1)
			le.Err = err.Error()
			http.Error(w, "proxy: upstream error: "+err.Error(), http.StatusBadGateway)
			return
		}
		le.OK = true
		le.Status = resp.StatusCode

		stripHopHeaders(resp.Header)
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
		resp.Body.Close()
		return
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request, hint Hint) {
	s.metrics.Tunnels.Add(1)
	start := time.Now()
	le := pool.ProxyLog{Client: r.RemoteAddr, Entry: "http", Method: "CONNECT"}
	defer func() {
		le.LatencyMS = time.Since(start).Milliseconds()
		s.logAccess(le)
	}()
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	le.Target = target
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy: hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	pc := s.live.Get().Proxy
	dialTimeout := pc.DialTimeout.Duration
	attempts := pc.Retry + 1
	exclude := map[int64]bool{}

	for i := 0; i < attempts; i++ {
		le.Attempts = i + 1
		node, err := s.sel.Pick(hint, exclude)
		if err != nil {
			le.Err = err.Error()
			code := "502 Bad Gateway"
			if errors.Is(err, ErrNoNode) {
				code = "503 Service Unavailable"
			}
			clientConn.Write([]byte("HTTP/1.1 " + code + "\r\n\r\n"))
			return
		}
		le.NodeID, le.NodeAddr = node.ID, nodeLabel(node)
		s.log.Debug("connect picked node", "node", node.ID, "addr", node.Addr(), "target", target, "hint", hint.Mode)
		upConn, err := DialUpstream(r.Context(), node, target, dialTimeout)
		if err != nil {
			s.metrics.DialFails.Add(1)
			s.reportFail(node.ID)
			exclude[node.ID] = true
			s.log.Debug("connect dial failed", "node", node.ID, "addr", node.Addr(), "target", target, "err", err)
			if i < attempts-1 {
				s.metrics.Retries.Add(1)
				continue
			}
			le.Err = "all upstream dials failed: " + err.Error()
			clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		le.OK = true
		clientConn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		a2b, b2a, elapsed := Pipe(clientConn, upConn, pc.TunnelIdleTimeout.Duration)
		le.Bytes = a2b + b2a
		upConn.Close()
		// 隧道秒断且零字节：疑似节点假活，归责一次
		if elapsed < 3*time.Second && a2b+b2a == 0 {
			s.reportFail(node.ID)
		}
		return
	}
}

func (s *Server) writePickError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNoNode) {
		http.Error(w, "proxy pool empty: no available node (check admin :9090)", http.StatusServiceUnavailable)
		return
	}
	http.Error(w, "proxy: "+err.Error(), http.StatusBadGateway)
}

func stripHopHeaders(h http.Header) {
	for _, token := range strings.Split(h.Get("Connection"), ",") {
		if t := strings.TrimSpace(token); t != "" {
			h.Del(t)
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}
