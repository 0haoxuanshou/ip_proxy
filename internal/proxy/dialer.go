package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"ipproxy/internal/pool"
)

// bufferedConn 保留 bufio 预读字节（CONNECT 200 响应后可能已读到隧道数据）。
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// DialUpstream 经上游节点建立到 target(host:port) 的隧道。
// socks5 节点走 SOCKS5 握手；http/https 节点走 CONNECT。
func DialUpstream(ctx context.Context, n *pool.Node, target string, timeout time.Duration) (net.Conn, error) {
	switch n.Type {
	case pool.TypeSOCKS5:
		return dialSOCKS5(ctx, n, target, timeout)
	case pool.TypeHTTP, pool.TypeHTTPS:
		return dialHTTPConnect(ctx, n, target, timeout)
	case pool.TypeDirect:
		// 池空兜底：本机直连目标
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", target)
	default:
		return nil, fmt.Errorf("unknown node type %q", n.Type)
	}
}

// TunnelDialer 适配 http.Transport.DialContext / socks 入口，统一走隧道拨号。
func TunnelDialer(n *pool.Node, timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("unsupported network %q", network)
		}
		return DialUpstream(ctx, n, addr, timeout)
	}
}

// DialPlain 直连上游 http/https 节点（不做 CONNECT），用于标准正向代理级联转发。
func DialPlain(ctx context.Context, n *pool.Node, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	if n.Type == pool.TypeHTTPS {
		return tls.DialWithDialer(d, "tcp", n.Addr(), &tls.Config{InsecureSkipVerify: true})
	}
	return d.DialContext(ctx, "tcp", n.Addr())
}

func dialSOCKS5(ctx context.Context, n *pool.Node, target string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", n.Addr())
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	fail := func(e error) (net.Conn, error) { conn.Close(); return nil, e }

	// 方法协商
	methods := []byte{0x00}
	if n.Username != "" {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fail(err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail(err)
	}
	if hdr[0] != 0x05 {
		return fail(fmt.Errorf("socks5 upstream bad version %d", hdr[0]))
	}
	switch hdr[1] {
	case 0x00:
	case 0x02:
		if len(n.Username) > 255 || len(n.Password) > 255 {
			return fail(fmt.Errorf("socks5 upstream credentials too long"))
		}
		auth := []byte{0x01, byte(len(n.Username))}
		auth = append(auth, n.Username...)
		auth = append(auth, byte(len(n.Password)))
		auth = append(auth, n.Password...)
		if _, err := conn.Write(auth); err != nil {
			return fail(err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return fail(err)
		}
		if ar[1] != 0x00 {
			return fail(fmt.Errorf("socks5 upstream auth rejected"))
		}
	case 0xFF:
		return fail(fmt.Errorf("socks5 upstream no acceptable auth method"))
	default:
		return fail(fmt.Errorf("socks5 upstream unsupported method %d", hdr[1]))
	}

	// CONNECT 请求（域名交给上游解析，避免本地 DNS 泄漏）
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fail(fmt.Errorf("bad target port %q", portStr))
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("target domain too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}

	// 应答：VER REP RSV ATYP BND.ADDR BND.PORT
	var rh [4]byte
	if _, err := io.ReadFull(conn, rh[:]); err != nil {
		return fail(err)
	}
	if rh[1] != 0x00 {
		return fail(fmt.Errorf("socks5 upstream CONNECT rejected, rep=%d", rh[1]))
	}
	var skip int
	switch rh[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(err)
		}
		skip = int(l[0])
	default:
		return fail(fmt.Errorf("socks5 upstream bad atyp %d", rh[3]))
	}
	if _, err := io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return fail(err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	return conn, nil
}

func dialHTTPConnect(ctx context.Context, n *pool.Node, target string, timeout time.Duration) (net.Conn, error) {
	conn, err := DialPlain(ctx, n, timeout)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	fail := func(e error) (net.Conn, error) { conn.Close(); return nil, e }

	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if n.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(n.Username + ":" + n.Password))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return fail(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("upstream CONNECT got %s", resp.Status))
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}
